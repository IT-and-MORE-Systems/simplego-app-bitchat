
static void receipt(bc_run_t *s, bool read)
{
    bc_direct_event_t *e = &s->event;
    for (unsigned i = 0; i < BC_RECEIPTS; ++i) {
        bc_receipt_t *r = s->receipts + i;
        if (!r->id || (r->phase != AWAIT_ACK && !(read && r->phase == ACKED)) ||
            r->generation != e->generation || r->until <= s->now ||
            e->item.message_id.len != BC_UUID || !same(r->peer, e->fingerprint, 32) ||
            !same(r->uuid, e->item.message_id.data, BC_UUID)) continue;
        pv_hit(read ? PV_read_received : PV_ack_received);
        s->h->on_delivery(r->id, read ? SGBC_READ : SGBC_DELIVERED);
        if (read) sodium_memzero(r, sizeof *r);
        else r->phase = ACKED;
        return;
    }
    if (!read) pv_hit(PV_ack_unmatched);
    do { hit(D_drop_rx_receipt); ++s->stats.packets_dropped; } while (0);
}

static bool deliver(bc_run_t *s, const uint8_t fp[32], bool priv, uint64_t stamp, bc_text_t text)
{
    if (bc_quitting() || !text.len || text.len > BC_FRAME_MAX) return false;
    /* All views are in attr, reassembly, expanded payload or direct event.
     * The signing scratch space is free for one terminated callback copy. */
    char *buf = (char *)s->mesh.work.scratch.arena;
    memcpy(buf, text.data, text.len);
    buf[text.len] = 0;
    sgbc_message_t m = {.text = buf, .text_len = text.len,
                        .timestamp_ms = stamp, .is_private = priv};
    memcpy(m.peer_fp, fp, 32);
    ++s->stats.messages_in;
    s->h->on_message(&m);
    sodium_memzero(&m, sizeof m);
    sodium_memzero(buf, text.len + 1u);
    return !bc_quitting();
}

/* SPDX-License-Identifier: AGPL-3.0-only */
/* Optional strict relay worker. Paths are availability hints only. */
static bool authenticated(bc_run_t *s, const uint8_t fp[32], uint64_t generation)
{
    return s->h->allow_peer && allowed(s, fp) &&
           bc_direct_has_signing_proof(s->db, fp, generation);
}

static void record_path(bc_run_t *s, const bc_direct_event_t *e, uint32_t ingress)
{
    bc_session_t *p = session(s, e->fingerprint);
    if (!p || !e->generation || e->generation != p->generation) return;
    size_t i = (size_t)(p - s->db->slots);
    if (s->guard.generation[i] != e->generation) {
        s->guard.generation[i] = e->generation;
        s->guard.paths[i] = 0;
    }
    s->guard.paths[i] |= ingress;
}

/* Cancel only locally owned traffic for the retired cryptographic peer.
 * Relay and public jobs already have per-slot generation checks. */
static void retire_session(bc_run_t *s, bc_session_t *p)
{
    for (size_t j = 0; j < s->count; ++j) {
        bc_tx_t *q = &s->out[(s->head + j) % BC_TX_DEPTH];
        if (q->origin != OWN || q->len < 2 ||
            (q->raw[1] != BC_ENCRYPTED && q->raw[1] != BC_HANDSHAKE)) continue;
        bc_decoded_t d;
        if (!bc_decode(&s->mesh.work, q->raw, q->len, &d) || !d.packet.recipient ||
            same(d.packet.recipient, p->fingerprint, 8)) q->targets = 0;
    }
    for (unsigned j = 0; j < BC_RECEIPTS; ++j) {
        bc_receipt_t *r = s->receipts + j;
        if (r->id && same(r->peer, p->fingerprint, 32) && r->phase != SUBMITTING)
            failure(s, r); /* pop() handles SUBMITTING exactly once. */
    }
    for (unsigned j = 0; j < BC_FRAG_SLOT_COUNT; ++j) {
        bc_frag_slot_t *slot = &s->mesh.fragments.slots[j];
        if (slot->total && same(slot->sender, p->fingerprint, 8) &&
            (slot->original_type == BC_HANDSHAKE || slot->original_type == BC_ENCRYPTED))
            sodium_memzero(slot, sizeof *slot);
    }
    sodium_memzero(p, sizeof *p);
}

static void retire_paths(bc_run_t *s, uint32_t retained)
{
    for (unsigned i = 0; i < BC_SESSION_COUNT; ++i) {
        bc_session_t *p = s->db->slots + i;
        s->guard.paths[i] &= retained;
        if (!p->used) continue;
        if (!p->generation || p->generation != s->guard.generation[i] || !s->guard.paths[i]) {
            retire_session(s, p);
            s->guard.paths[i] = 0;
            s->guard.generation[i] = 0;
        }
    }
}

/* Re-encrypting an already delivered UUID with a fresh nonce must not
 * duplicate its callback. Re-ack only a byte-identical authenticated retry.
 * Scope the ledger to this running service, independent of session renewal. */
static bool deliver_once(bc_run_t *s, const bc_direct_event_t *e, uint64_t stamp)
{
    uint8_t *input = (uint8_t *)s->mesh.work.scratch.arena;
    uint8_t key[32], digest[32];
    const bc_private_t *m = &e->item;
    size_t n = m->message_id.len, len = m->text.len;
    if (!n || n > BC_PRIVATE_ID_MAX || !len || len > BC_PRIVATE_TEXT_MAX ||
        n + len + 33u > BC_WORK_ARENA) return false;
    memcpy(input, e->fingerprint, 32);
    input[32] = (uint8_t)n;
    memcpy(input+33, m->message_id.data, n);
    memcpy(input+33+n, m->text.data, len);
    bool ok = bc_sha256(input, 33+n, key) && bc_sha256(input, 33+n+len, digest);
    sodium_memzero(input, 33+n+len);
    if (!ok) goto done;
    for (unsigned i = 0; i < s->guard.used; ++i) {
        if (!same(s->guard.keys[i], key, 32)) continue;
        ok = same(s->guard.values[i], digest, 32);
        if (ok) ++s->stats.duplicates;
        else ++s->stats.packets_dropped;
        goto done;
    }
    ok = deliver(s, e->fingerprint, true, stamp, m->text);
    if (ok) {
        unsigned i = s->guard.cursor;
        memcpy(s->guard.keys[i], key, 32);
        memcpy(s->guard.values[i], digest, 32);
        s->guard.cursor = (i+1u) % BC_PRIVATE_RECENT;
        if (s->guard.used < BC_PRIVATE_RECENT) ++s->guard.used;
    }
done:
    sodium_memzero(key, sizeof key);
    sodium_memzero(digest, sizeof digest);
    return ok;
}

static bool unseal_x(void *ctx, uint8_t out[32])
{
    return bc_loan_key(ctx, out, NULL);
}

static void private_input(bc_run_t *s, bc_link_t *l, const bc_decoded_t *d)
{
    bc_direct_event_t *e = &s->event;
    int index = peer_index(s, d->packet.sender);
    if (index < 0) {
        do { hit(D_drop_rx_unknown); ++s->stats.packets_dropped; } while (0);
        return;
    }
    const bc_peer_binding_t *b = s->mesh.bindings + index;
    uint8_t fp[32];
    if (!bc_fingerprint(b->noise, fp) || !allowed(s, fp)) {
        sodium_memzero(fp, sizeof fp);
        do { hit(D_drop_rx_denied); ++s->stats.packets_dropped; } while (0);
        return;
    }
    sodium_memzero(fp, sizeof fp);
    l->unseal_x = unseal_x;
    l->unseal_ctx = s;
    bc_direct_result_t r = bc_direct_receive(s->db, &s->cache, &s->mesh, l,
        s->attr.data, s->attr.len, NULL, e);
    if (r == BC_DIRECT_DROP) do { hit(D_drop_rx_private); ++s->stats.packets_dropped; } while (0);
    if (r == BC_DIRECT_REPEAT) ++s->stats.duplicates;
    /* Queue M3 before proof and messages. Fail closed if only part fits. */
    if (e->response.len || e->proof.len) {
        size_t need = (e->response.len != 0) + (e->proof.len != 0);
        if (s->count + need > BC_TX_DEPTH ||
            (e->response.len && !send_frame(s, &e->response, 0)) ||
            (e->proof.len && !send_frame(s, &e->proof, 0))) {
            ++s->stats.queue_full;
            bc_direct_forget(s->db, e->fingerprint);
        }
    }
    if (r == BC_DIRECT_TEXT || r == BC_DIRECT_DELIVERED || r == BC_DIRECT_READ) {
        if (!authenticated(s, e->fingerprint, e->generation)) {
            ++s->stats.packets_dropped;
            bc_direct_event_clear(e);
            return;
        }
    }
    if (e->generation) record_path(s, e, l->ingress);
    if (r == BC_DIRECT_TEXT && deliver_once(s, e, d->packet.timestamp)) {
        bc_private_t ack = {.type = BC_PRIVATE_DELIVERED, .message_id = e->item.message_id};
        unsigned slot = (s->head + s->count) % BC_TX_DEPTH;
        if (!bc_direct_send(s->db, e->fingerprint, e->generation, &ack,
                            s->now, s->utc, &s->encrypted)) {
            pv_hit(PV_ack_seal_fail);
            hit(D_drop_tx_ack);
            ++s->stats.packets_dropped;
        } else if (!send_frame(s, &s->encrypted, 0)) {
            pv_hit(PV_ack_queue_fail);
        } else {
            /* Worker-local flag only, never included on the wire. */
            s->out[slot].delivery_ack = true;
        }
    }
    if (r == BC_DIRECT_DELIVERED || r == BC_DIRECT_READ) receipt(s, r == BC_DIRECT_READ);
    bc_direct_event_clear(e);
}

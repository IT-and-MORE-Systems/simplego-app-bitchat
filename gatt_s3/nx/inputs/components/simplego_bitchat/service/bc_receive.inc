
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
    if (r == BC_DIRECT_TEXT && deliver(s, e->fingerprint, true, d->packet.timestamp, e->item.text)) {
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

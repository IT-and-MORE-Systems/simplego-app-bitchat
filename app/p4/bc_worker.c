// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_service.h"
#include "bc_fixture.h"
_Static_assert(BC_PEERS == SGBC_MAX_PEERS && BC_HISTORY_LINKS == BC_RADIO_LINKS, "limits");
_Static_assert(BC_OUT_MAX >= BC_DIRECT_FRAME && BC_OUT_MAX >= BC_LINK_VALUE_MAX, "frame");
_Static_assert(BC_WORK_ARENA > BC_FRAME_MAX, "text terminator");

static bool same(const void *a, const void *b, size_t n)
{
    return sodium_memcmp(a, b, n) == 0;
}

static int peer_index(bc_run_t *s, const uint8_t id[8])
{
    for (unsigned i = 0; i < BC_PEERS; ++i) {
        const bc_peer_binding_t *b = s->mesh.bindings + i;
        if (b->occupied && same(b->sender, id, 8)) return (int)i;
    }
    return -1;
}

static bc_session_t *session(bc_run_t *s, const uint8_t fp[32])
{
    for (unsigned i = 0; i < BC_SESSION_COUNT; ++i) {
        bc_session_t *p = s->db->slots + i;
        if (p->used && same(p->fingerprint, fp, 32)) return p;
    }
    return NULL;
}

static bool allowed(bc_run_t *s, const uint8_t fp[32])
{
    int i = peer_index(s, fp);
    if (i < 0) return false;
    bc_peer_binding_t *b = s->mesh.bindings + i;
    uint8_t full[32];
    bool ok = bc_fingerprint(b->noise, full) && same(full, fp, 32) &&
              (!s->h->allow_peer || s->h->allow_peer(full, b->signing));
    sodium_memzero(full, sizeof full);
    if (!ok) bc_direct_forget(s->db, fp);
    return ok;
}

static bc_link_t link_for(bc_run_t *s, unsigned slot)
{
    bool relay = s->relay && !s->pressure;
    return (bc_link_t){
        .self = s->db->fingerprint, .now_ms = s->now, .utc_ms = s->utc,
        .links = s->links, .central = s->central, .ingress = 1u << slot,
        .relay = relay, .allow_direct_relay = relay, .allow_fragment_relay = relay,
        .allow_peer = s->h->allow_peer
    };
}

static bool history(const bc_run_t *s)
{
    return s->history_enabled && !s->pressure;
}

static void failure(bc_run_t *s, bc_receipt_t *r)
{
    const uint64_t id = r->id;
    bool acked = r->phase == ACKED;
    sodium_memzero(r, sizeof *r);
    if (id && !acked) s->h->on_delivery(id, SGBC_FAILED);
}

static bool queue(bc_run_t *s, const uint8_t *raw, size_t n, uint32_t mask,
                  bc_origin_t origin, uint64_t id)
{
    mask &= s->writable;
    /* Reserve the last four slots for our own traffic and XX control. */
    size_t limit = origin == OWN ? BC_TX_DEPTH : BC_TX_DEPTH - 4u;
    if (!mask || !n || n > BC_OUT_MAX || s->count >= limit || bc_quitting()) {
        if (s->count >= limit) ++s->stats.queue_full;
        do { hit(s->count >= limit ? D_drop_tx_queue_full : !mask ? D_drop_tx_no_target : D_drop_tx_invalid); ++s->stats.packets_dropped; } while (0);
        return false;
    }
    bc_tx_t *q = &s->out[(s->head + s->count) % BC_TX_DEPTH];
    q->expires = s->now + (origin == OWN ? 5000u : 1500u);
    q->id = id;
    q->len = n;
    q->targets = mask;
    q->origin = origin;
    memcpy(q->raw, raw, n);
    for (unsigned i = 0; i < BC_RADIO_LINKS; ++i)
        q->generations[i] = s->view.link[i].generation;
    ++s->count;
    hit(D_tx_queue);
    return true;
}

/* A receipt can race the remaining copies on other links. Transition to
 * SENT immediately after the first complete submission to a single link. */
static void submitted(bc_run_t *s, bc_tx_t *q)
{
    if (q->success) return;
    q->success = true;
    if (history(s) && q->origin == OWN &&
        (q->raw[1] == BC_ANNOUNCE || q->raw[1] == BC_PUBLIC))
        (void)bc_history_note(&s->history, &s->mesh, q->raw, q->len, s->utc);
    if (q->origin == SYNC_REQUEST) {
        bc_link_t l = link_for(s, q->slot);
        bc_history_sent(&s->history, &l, s->neighbors[q->slot].id, q->generations[q->slot]);
    }
    if (!q->id) return;
    for (unsigned i = 0; i < BC_RECEIPTS; ++i) {
        bc_receipt_t *r = s->receipts + i;
        if (r->id == q->id) {
            r->phase = AWAIT_ACK;
            r->until = s->now + 120000u;
            break;
        }
    }
    ++s->stats.messages_sent;
    s->h->on_delivery(q->id, SGBC_SENT);
}

static void pop(bc_run_t *s)
{
    bc_tx_t *q = s->out + s->head;
    if (q->delivery_ack && !q->success) pv_hit(PV_ack_worker_fail);
    if (!q->success && q->id) {
        for (unsigned i = 0; i < BC_RECEIPTS; ++i) {
            bc_receipt_t *r = s->receipts + i;
            if (r->id == q->id) sodium_memzero(r, sizeof *r);
        }
        s->h->on_delivery(q->id, SGBC_FAILED);
    }
    sodium_memzero(q, sizeof *q);
    s->head = (s->head + 1u) % BC_TX_DEPTH;
    --s->count;
}

static bc_tx_result_t transmit(bc_run_t *s, bc_tx_t *q)
{
    bc_radio_link_t *l = &s->view.link[q->slot];
    if (!l->budget || l->generation != q->generations[q->slot]) {
        hit(D_tx_generation); return BC_TX_DROP;
    }
    if (q->origin == SYNC_REQUEST || q->origin == SYNC_REPLY) {
        if (!history(s) || !s->neighbors[q->slot].identified) { hit(D_tx_policy); return BC_TX_DROP; }
    }
    const uint8_t *data = q->raw;
    size_t len = q->len;
    size_t budget = q->force_train && l->budget > NX_TEST_CAP ? NX_TEST_CAP : l->budget;
    if (!q->split && q->origin == OWN && q->id) {
        nx_set(NX_wire, len);
        nx_set(NX_budget, budget);
        nx_set(NX_forced, budget != l->budget);
        nx_set(NX_parts, 1);
    }
    if (!q->split && len > budget) {
        if (q->origin != OWN) { hit(D_tx_policy); return BC_TX_DROP; }
        uint8_t random[32];
        bool ok = bc_random32(random) &&
                  bc_split_init(&s->mesh.work, data, len, random, budget, &q->train);
        sodium_memzero(random, sizeof random);
        if (!ok) { hit(D_tx_split_failure); return BC_TX_DROP; }
        q->split = true;
        if (q->id) nx_set(NX_parts, q->train.count);
    }
    if (q->split) {
        if (!bc_split_part(&s->mesh.work, &q->train, q->part, s->part, sizeof s->part, &len) ||
            len > l->budget) { hit(D_tx_split_failure); return BC_TX_DROP; }
        data = s->part;
    }
    if (bc_quitting() || (q->origin != OWN && bc_pressure())) { hit(D_tx_policy); return BC_TX_DROP; }
    unsigned tag = 0;
    if (q->origin == OWN) {
        tag = q->raw[1] == BC_ANNOUNCE ? BC_TAG_ANN :
              q->raw[1] == BC_PUBLIC ? BC_TAG_PUB : BC_TAG_PRIVATE;
        if (!q->part) tag |= BC_FIRST;
        if (!q->split || q->part+1 == q->train.count) tag |= BC_LAST;
        if (q->split) tag |= BC_SPLIT;
        if (q->delivery_ack) tag |= BC_ACK;
    }
    return bc_radio_post(&s->radio, q->slot, l->generation, data, len, tag);
}

static void drain(bc_run_t *s)
{
    for (unsigned fuel = 0; fuel < 6 && s->count && !bc_quitting(); ++fuel) {
        bc_tx_t *q = s->out + s->head;
        if (s->now >= q->expires || !q->targets || (s->pressure && q->origin != OWN)) {
            do { hit(s->now >= q->expires ? D_drop_tx_expired : !q->targets ? D_drop_tx_no_target : D_drop_tx_pressure); ++s->stats.packets_dropped; } while (0);
            pop(s);
            continue;
        }
        while (q->slot < BC_RADIO_LINKS && !(q->targets & (1u << q->slot))) {
            q->split = false;
            q->part = 0;
            ++q->slot;
        }
        if (q->slot == BC_RADIO_LINKS) {
            pop(s);
            continue;
        }
        if (s->pace > s->now) break;
        bc_tx_result_t rc = transmit(s, q);
        if (rc == BC_TX_BUSY) break;
        if (rc == BC_TX_OK) {
            ++s->stats.packets_out;
            if (q->split) { hit(D_tx_fragment); if (q->id) nx_hit(NX_submitted); }
            if (q->origin == TRANSIT) ++s->stats.packets_relayed;
            if (q->split && ++q->part < q->train.count) {
                s->pace = s->now + 20u;
                break;
            }
            submitted(s, q);
        } else do { hit(D_drop_tx_worker); ++s->stats.packets_dropped; } while (0);
        ++q->slot;
        q->split = false;
        q->part = 0;
    }
}

/* Retain a unique logical millisecond for locally signed duplicates. */
static bool publish(bc_run_t *s, uint8_t type, const uint8_t *data, size_t n,
                    uint32_t mask, uint64_t id)
{
    uint64_t stamp = s->utc;
    if (stamp <= s->previous_stamp) {
        if (s->previous_stamp == UINT64_MAX || s->previous_stamp - stamp >= 1000u)
            return false;
        stamp = s->previous_stamp + 1u;
    }
    bc_packet_t p = {.version = 1, .type = type, .sender = s->db->fingerprint,
                     .ttl = 7, .timestamp = stamp, .wire_payload = data, .wire_len = n};
    if (type == BC_PUBLIC && n == NX_PUBLIC && nx_fixture(NULL,data,n) &&
        !bc_prepare(&s->mesh.work, &p, data, n, true)) return false;
    if (type == BC_PUBLIC) nx_set(NX_compressed, p.compressed);
    uint8_t key[64], sig[64];
    size_t written = 0;
    bool ok = bc_loan_key(s, NULL, key) && bc_sign(&s->mesh.work, &p, key, sig);
    sodium_memzero(key, sizeof key);
    p.signature = sig;
    ok = ok && bc_encode(&p, false, s->wire, sizeof s->wire, &written);
    sodium_memzero(sig, sizeof sig);
    if (!ok) { hit(D_sign_reject); return false; }
    hit(type == BC_ANNOUNCE ? D_signed_ann : D_signed_pub);
    bc_stamp_record(type == BC_PUBLIC, s->wire);
    bc_decoded_t decoded;
    if (!bc_decode(&s->mesh.work, s->wire, written, &decoded) ||
        decoded.packet.timestamp != stamp || decoded.packet.type != type ||
        !same(decoded.packet.sender, s->db->fingerprint, 8) ||
        !bc_verify(&s->mesh.work, &decoded.packet, s->db->signing)) {
        hit(D_sign_reject);
        return false;
    }
    hit(type == BC_ANNOUNCE ? D_verify_ann : D_verify_pub);
    s->previous_stamp = stamp;
    if (!queue(s, s->wire, written, mask, OWN, id)) return false;
    return true;
}

static void announce(bc_run_t *s)
{
    uint32_t mask = 0;
    for (unsigned i = 0; i < BC_RADIO_LINKS; ++i)
        if ((s->writable & (1u << i)) && s->neighbors[i].announce <= s->now)
            mask |= 1u << i;
    if (!mask || s->count >= BC_TX_DEPTH - 2u) return;
    uint8_t data[SGBC_NICK_MAX+74u];
    bc_announce_t a = {
        .has_capabilities = s->db->media!=NULL, .capabilities=s->db->media?PM_BIT:0,
        .nickname = {(const uint8_t *)s->nickname, strlen(s->nickname)},
        .noise_public_key = {s->db->local, 32}, .signing_public_key = {s->db->signing, 32}
    };
    size_t n = 0;
    bool ok = bc_announce_encode(&a, data, sizeof data, &n) &&
              publish(s, BC_ANNOUNCE, data, n, mask, 0);
    sodium_memzero(data, sizeof data);
    if (!ok) {
        if (!bc_quitting()) s->fatal = true;
        return;
    }
    unsigned period = s->power == SGBC_POWER_FAST ? 10000u :
                      s->power == SGBC_POWER_LOW || s->pressure ? 30000u : 15000u;
    for (unsigned i = 0; i < BC_RADIO_LINKS; ++i)
        if (mask & (1u << i)) s->neighbors[i].announce = s->now + period;
}

static void command(bc_run_t *s)
{
    bc_command_t *c = &s->command;
    s->h->on_delivery(c->id, SGBC_QUEUED);
    if (!bc_quitting() && s->writable) {
        if (!c->private_chat) {
            if (publish(s, BC_PUBLIC, c->data, c->len, s->writable, c->id)) return;
        } else if (c->len <= SGBC_PRIVATE_MAX && allowed(s, c->to)) {
            bc_receipt_t *slot = NULL;
            for (unsigned i = 0; i < BC_RECEIPTS; ++i) {
                bc_receipt_t *r = s->receipts + i;
                if (!r->id) { slot = r; break; }
                if (r->phase == ACKED && (!slot || r->until < slot->until)) slot = r;
            }
            if (slot) {
                sodium_memzero(slot, sizeof *slot);
                if (bc_uuid(slot->uuid)) {
                    slot->id = c->id;
                    slot->until = s->now + 32000u;
                    memcpy(slot->peer, c->to, 32);
                    memcpy(slot->text, c->data, c->len);
                    slot->len = c->len;
                    return;
                }
            } else ++s->stats.queue_full;
        }
    }
    s->h->on_delivery(c->id, SGBC_FAILED);
}

static bool send_frame(bc_run_t *s, bc_direct_frame_t *frame, uint64_t id)
{
    return queue(s, frame->bytes, frame->len, s->writable, OWN, id);
}

static bool begin_session(bc_run_t *s, bc_receipt_t *r)
{
    uint8_t x[32];
    bool ok = bc_loan_key(s, x, NULL) &&
              bc_direct_begin(s->db, &s->mesh, r->peer, x, s->now, s->utc, &s->encrypted);
    sodium_memzero(x, sizeof x);
    if (!ok) return false;
    r->attempt = s->now + BC_XX_WAIT2_MS + 500u;
    return send_frame(s, &s->encrypted, 0);
}

/* Retain a plaintext command only until sealing. Do not retry ciphertext or
 * silently downgrade to a public message. Failed handshakes can use fresh XX. */
static void pending(bc_run_t *s)
{
    for (unsigned i = 0; i < BC_RECEIPTS && !bc_quitting(); ++i) {
        bc_receipt_t *r = s->receipts + i;
        if (!r->id || r->phase == SUBMITTING) continue;
        if (s->now >= r->until) {
            if (r->phase == AWAIT_ACK) pv_hit(PV_ack_timeout);
            failure(s, r);
            continue;
        }
        if (r->phase != WAIT_SESSION || !s->writable || s->count >= BC_TX_DEPTH-2u) continue;
        bc_session_t *p = session(s, r->peer);
        bool renew = p && bc_direct_renew_due(s->db, r->peer, s->now);
        if (!p || !p->generation || renew) {
            if ((p && p->bank[1u-p->active].phase != BC_XX_OFF) || s->now < r->attempt) continue;
            if (!allowed(s, r->peer) || !begin_session(s, r)) failure(s, r);
            continue;
        }
        if (!s->h->allow_peer || !allowed(s, r->peer)) {
            failure(s, r);
            continue;
        }
        if (!bc_direct_has_signing_proof(s->db, r->peer, p->generation)) continue;
        bc_private_t item = { .type = BC_PRIVATE_MESSAGE, .message_id = {r->uuid, BC_UUID},
                              .text = {r->text, r->len} };
        r->generation = p->generation;
        if (!allowed(s, r->peer) ||
            !bc_direct_send(s->db, r->peer, r->generation, &item, s->now, s->utc, &s->encrypted) ||
            !send_frame(s, &s->encrypted, r->id)) {
            failure(s, r);
            continue;
        }
        if (r->len == NX_PRIVATE && nx_fixture(NULL,r->text,r->len))
            s->out[(s->head+s->count-1u)%BC_TX_DEPTH].force_train = true;
        r->phase = SUBMITTING;
        sodium_memzero(r->text, sizeof r->text);
    }
}

#include "bc_receive.inc"

static void observe(bc_run_t *s, unsigned slot, const bc_rx_t *v, bool local)
{
    const bc_packet_t *p = &v->decoded.packet;
    int index = peer_index(s, p->sender);
    if (index < 0 || v->announce.nickname.len > SGBC_NICK_MAX) {
        do { hit(D_drop_rx_peer); ++s->stats.packets_dropped; } while (0);
        return;
    }
    sgbc_peer_t peer = {0};
    if (!bc_fingerprint(v->announce.noise_public_key.data, peer.fingerprint)) {
        do { hit(D_drop_rx_binding); ++s->stats.packets_dropped; } while (0);
        return;
    }
    memcpy(peer.nickname, v->announce.nickname.data, v->announce.nickname.len);
    bc_session_t *session_info = session(s, peer.fingerprint);
    peer.session_active = session_info && session_info->generation;
    peer.signing_proof = peer.session_active && session_info->peer_state;
    bc_publish_peer(s, (unsigned)index, &peer);
    sodium_memzero(&peer, sizeof peer);

    /* A link hint for bounded sync only. TTL is mutable and never proof.
     * On conflicts leave this link out of sync until it reconnects. */
    if (!local) return;
    bc_neighbor_t *nb = &s->neighbors[slot];
    if (nb->identified && !same(nb->id, p->sender, 8)) {
        nb->identified = false;
        nb->ambiguous = true;
        sodium_memzero(&s->history.link[slot], sizeof s->history.link[slot]);
    }
    if (!nb->identified && !nb->ambiguous) {
        nb->identified = true;
        memcpy(nb->id, p->sender, 8);
        nb->request = s->now + 1000u;
    }
}

#include "bc_input.inc"

static void gossip(bc_run_t *s)
{
    bc_history_expire(&s->history, s->utc);
    for (unsigned i = 0; i < BC_RADIO_LINKS; ++i) {
        bc_neighbor_t *nb = s->neighbors + i;
        if (!(s->writable & (1u << i)) || !nb->identified ||
            s->count >= BC_TX_DEPTH-4u || bc_quitting()) continue;
        bc_link_t l = link_for(s, i);
        const bc_radio_link_t *link = s->view.link + i;
        size_t n = 0;
        if (nb->request <= s->now && link->budget >= 155u) {
            uint8_t key[64];
            bool ok = bc_loan_key(s, NULL, key) &&
                      bc_history_request(&s->history, &s->mesh, &l, nb->id, key,
                                         s->wire, link->budget, &n);
            sodium_memzero(key, sizeof key);
            if (ok) (void)queue(s, s->wire, n, 1u << i, SYNC_REQUEST, 0);
            nb->request = s->now + BC_HISTORY_INTERVAL_MS;
        }
        if (bc_history_poll(&s->history, &s->mesh, &l, nb->id, link->generation, s->wire,
                            link->budget, &n))
            (void)queue(s, s->wire, n, 1u << i, SYNC_REPLY, 0);
    }
}

static bool poll_links(bc_run_t *s)
{
    bc_radio_view_t v = {0};
    if (!bc_radio_poll(&s->radio, &v) || !v.ready) return false;
    s->stats.packets_dropped += (uint32_t)(v.drops - s->view.drops);
    uint32_t previous = s->links, retained = 0;
    s->links = s->central = s->writable = 0;
    s->stats.links = 0;
    for (unsigned i = 0; i < BC_RADIO_LINKS; ++i) {
        uint32_t bit = 1u << i;
        bc_radio_link_t *old = &s->view.link[i], *l = &v.link[i];
        if (l->budget > BC_LINK_VALUE_MAX) return false;
        if (l->generation != old->generation) {
            if (l->generation) nx_hit(NX_ready);
            bc_mesh_disconnect(&s->mesh, bit);
            sodium_memzero(&s->history.link[i], sizeof s->history.link[i]);
            sodium_memzero(s->neighbors + i, sizeof s->neighbors[i]);
            for (unsigned k = 0; k < s->count; ++k)
                s->out[(s->head+k) % BC_TX_DEPTH].targets &= ~bit;
        } else if (l->generation) retained |= bit;
        if (!l->generation) continue;
        ++s->stats.links;
        s->links |= bit;
        if (l->central) s->central |= bit;
        if (l->budget) {
            s->writable |= bit;
            if (!old->budget || l->generation != old->generation)
                s->neighbors[i].announce = s->now; /* First writable turn, before commands. */
        }
    }
    if (retained && (previous & ~retained)) retire_paths(s, retained);
    if (previous && !retained) {
        sodium_memzero(&s->media,sizeof s->media);pm_binding.pending=0;pm_binding.state=6;pm_binding.proved=0;
        /* No surviving path. Do not send with a stale session after a peer
         * reset. Keep the public cache and sealed identity across reconnects. */
        for (unsigned i=0; i<BC_SESSION_COUNT; ++i)
            if (s->db->slots[i].generation) nx_hit(NX_sessions);
        sodium_memzero(s->db->slots, sizeof s->db->slots);
        bc_frag_clear(&s->mesh.fragments);
        nx_hit(NX_lost);
        /* SUBMITTING is failed once by pop() after its target mask is cleared. */
        for (unsigned i=0; i<BC_RECEIPTS; ++i) {
            bc_receipt_t *r = s->receipts+i;
            if (!r->id) continue;
            if (r->phase != ACKED) nx_hit(NX_interrupted);
            if (r->phase != SUBMITTING) failure(s,r);
        }
        for (unsigned i=0; i<BC_COMMANDS && bc_take_command(s); ++i) {
            nx_hit(NX_stale_commands);
            s->h->on_delivery(s->command.id,SGBC_FAILED);
            sodium_memzero(&s->command,sizeof s->command);
        }
    }
    s->view = v;
    return true;
}

static void presence(bc_run_t *s)
{
    for (unsigned i = 0; i < BC_PEERS; ++i) {
        if (!s->io.present[i]) continue;
        if (!bc_mesh_reachable(&s->mesh.bindings[i], s->now)) {
            bc_publish_peer(s, i, NULL);
            continue;
        }
        bc_session_t *p = session(s, s->io.peers[i].fingerprint);
        bc_peer_session(s, i, p && p->generation, p && p->generation && p->peer_state);
    }
}

#include "pump.inc"

bool bc_run_step(bc_run_t *s)
{
    if (!s->h->allow_peer) return false;
    s->now = bc_clock();
    s->utc = s->h->utc_ms();
    if (!s->utc || !poll_links(s) || !s->h->entropy_ready() ||
        !bc_direct_tick(s->db, s->now)) return false;
    bool pressure = bc_pressure();
    if (pressure && !s->pressure) {
        bc_mesh_cancel(&s->mesh);
        bc_history_clear(&s->history);
        for (size_t i = 0; i < s->count; ++i) {
            bc_tx_t *q = &s->out[(s->head+i)%BC_TX_DEPTH];
            if (q->origin != OWN) q->targets = 0;
        }
    }
    s->pressure = pressure;
    s->db->media=pm_binding.io.store ? &pm_binding.io : NULL;
    announce(s);
    for (unsigned i = 0; i < 6 && !s->fatal && bc_take_attr(s); ++i) {
        receive(s);
        sodium_memzero(&s->attr, sizeof s->attr);
    }
    if (s->fatal || bc_quitting()) return false;
    presence(s);
    if (!bc_quitting() && bc_take_command(s)) {
        command(s);
        sodium_memzero(&s->command, sizeof s->command);
    }
    pending(s);
    if (s->fatal || bc_quitting()) return false;
    size_t n;
    uint32_t mask;
    while (bc_mesh_poll(&s->mesh, s->now, s->writable, s->wire, sizeof s->wire, &n, &mask))
        (void)queue(s, s->wire, n, mask, TRANSIT, 0);
    if (history(s)) gossip(s);
    if (s->fatal || bc_quitting()) return false;
    drain(s);
    extern void media_dispatch(bool);
    media_dispatch(false);
    media_pump(s);
    media_dispatch(true);
    return true;
}

void bc_cancel_work(bc_run_t *s)
{
    while (bc_take_command(s)) {
        s->h->on_delivery(s->command.id, SGBC_FAILED);
        sodium_memzero(&s->command, sizeof s->command);
    }
    while (s->count) pop(s);
    for (unsigned i = 0; i < BC_RECEIPTS; ++i) failure(s, s->receipts+i);
    sodium_memzero(&s->guard, sizeof s->guard);
    bc_direct_event_clear(&s->event);
    sodium_memzero(&s->media,sizeof s->media);
    bc_direct_clear(s->db, &s->cache);
    bc_history_clear(&s->history);
    bc_mesh_clear(&s->mesh);
}

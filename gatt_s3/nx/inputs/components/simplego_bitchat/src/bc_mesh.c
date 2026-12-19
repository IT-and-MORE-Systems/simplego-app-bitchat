// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_mesh.h"
#include "bc_diag.h"
#include "bc_crypto.h"
#include "bc_noise.h"
#include "bc_primitives.h"
#include <string.h>

enum { TRANSIT_XX = 0x10, TRANSIT_CIPHER = 0x11 };

_Static_assert(BC_FRAME_MAX == BC_FRAG_FRAME_MAX, "inconsistent frame limits");
_Static_assert(BC_WORK_ARENA >= BC_FRAME_MAX + 17u, "scratch capacity");
_Static_assert(sizeof(bc_mesh_t) <= 400u * 1024u, "protocol PSRAM share");

bool bc_split_init(bc_wire_work_t *work, const uint8_t *frame, size_t len,
                   const uint8_t id[8], size_t budget, bc_train_t *train)
{
    if (!train) return false;
    *train = (bc_train_t){0};
    bc_decoded_t d;
    if (!id || len <= budget || budget > BC_LINK_VALUE_MAX ||
        !bc_decode(work, frame, len, &d) || d.packet.type == BC_FRAGMENT) return false;
    bc_packet_t p = d.packet;
    p.type = BC_FRAGMENT;
    p.version = p.route ? 2 : 1;
    p.signature = NULL;
    p.compressed = false;
    p.wire_payload = NULL;
    p.wire_len = 0;
    size_t cost = BC_FRAG_HEADER + (p.route ? 25u + 8u * p.route_count : 22u)
                  + (p.recipient ? 8u : 0u);
    if (budget <= cost) return false;
    size_t chunk = budget - cost;
    size_t n = bc_frag_count(len, chunk);
    if (!n) return false;
    *train = (bc_train_t){ .outer = p, .frame = frame, .frame_len = len,
                          .count = n, .chunk = chunk, .value_budget = budget };
    memcpy(train->id, id, 8);
    return true;
}

bool bc_split_part(bc_wire_work_t *work, const bc_train_t *train, size_t index,
                   uint8_t *out, size_t cap, size_t *written)
{
    if (!written) return false;
    *written = 0;
    if (!work || !train || !train->frame || train->frame_len < 22 || index >= train->count ||
        train->value_budget > BC_LINK_VALUE_MAX) return false;
    bc_packet_t p = train->outer;
    p.wire_len = bc_frag_encode(work->expanded, sizeof work->expanded, train->id,
                                train->frame[1], train->frame, train->frame_len,
                                train->chunk, index);
    if (!p.wire_len) return false;
    p.wire_payload = work->expanded;
    if (cap > train->value_budget) cap = train->value_budget;
    return bc_encode(&p, false, out, cap, written);
}

static bool eq(const uint8_t *a, const uint8_t *b, size_t n)
{
    return sodium_memcmp(a, b, n) == 0;
}

static bool broadcast(const uint8_t *id)
{
    static const uint8_t all[8] = {255,255,255,255,255,255,255,255};
    return !id || eq(id, all, 8);
}

static bool fresh_sender(const bc_link_t *l, const bc_packet_t *p)
{
    uint64_t skew = p->timestamp > l->utc_ms ? p->timestamp - l->utc_ms : l->utc_ms - p->timestamp;
    if (skew > BC_LIVE_SKEW_MS) hit(D_rx_time_skew);
    return l->utc_ms && p->timestamp && skew <= BC_LIVE_SKEW_MS && !p->rsr &&
           !broadcast(p->sender) && !eq(p->sender, l->self, 8);
}

static bool live(const bc_link_t *l, const bc_packet_t *p)
{
    return fresh_sender(l, p) && !p->route && broadcast(p->recipient);
}

bool bc_mesh_reachable(const bc_peer_binding_t *peer, uint64_t now_ms)
{
    return peer && peer->occupied && peer->observed_ms <= now_ms &&
           now_ms - peer->observed_ms <= BC_REACHABLE_MS;
}

/* Never evict or silently replace a session binding. On first contact a
 * verified self-announcement is a candidate, not out-of-band authentication. */
static bc_peer_binding_t *binding(bc_mesh_t *s, const uint8_t sender[8])
{
    bc_peer_binding_t *slot = NULL;
    for (size_t i = 0; i < BC_PEERS; ++i) {
        bc_peer_binding_t *b = s->bindings + i;
        if (b->occupied && eq(b->sender, sender, 8)) return b;
        if (!b->occupied && !slot) slot = b;
    }
    return slot;
}

static bool authenticate(bc_mesh_t *s, const bc_decoded_t *d, bc_rx_t *v,
                   bc_peer_binding_t **selected)
{
    const bc_packet_t *p = &d->packet;
    if (!p->signature) { hit(D_rx_auth_absent); return false; }
    bc_peer_binding_t *b = binding(s, p->sender);
    if (!b) {
        if (p->type == BC_ANNOUNCE) ++s->counts.bindings_full;
        return false;
    }
    *selected = b;
    if (p->type == BC_PUBLIC) {
        if (!b->occupied) { hit(D_rx_auth_unbound); return false; }
        if (!bc_public_decode(d->data, d->len, &v->text)) { hit(D_rx_auth_payload); return false; }
        if (!bc_verify(&s->work, p, b->signing)) { hit(D_rx_auth_signature); return false; }
        return true;
    }
    if (p->type != BC_ANNOUNCE || !bc_announce_decode(d->data, d->len, &v->announce)) {
        hit(D_rx_auth_payload); return false;
    }
    const uint8_t *signing = v->announce.signing_public_key.data;
    const uint8_t *noise = v->announce.noise_public_key.data;
    uint8_t expected[8];
    bool ok = bc_peer_id(noise, expected) && eq(expected, p->sender, 8) &&
              (!b->occupied || (eq(b->noise, noise, 32) && eq(b->signing, signing, 32) &&
                                p->timestamp >= b->latest_announce));
    if (!ok) hit(D_rx_auth_key);
    else if (!bc_verify(&s->work, p, signing)) { hit(D_rx_auth_signature); ok = false; }
    sodium_memzero(expected, sizeof expected);
    return ok;
}

/* Insert only authenticated, complete frames. Relay duplicate cancellation
 * is independent of local delivery and still sees a verified repeat. */
static bool seen(bc_mesh_t *s, const uint8_t digest[32])
{
    for (size_t i = 0; i < s->used; ++i) {
        bc_seen_t *e = &s->recent[i];
        if (s->now - e->time <= BC_RELAY_SEEN_MS && eq(e->digest, digest, 32)) return true;
    }
    bc_seen_t *e = &s->recent[s->next];
    e->time = s->now;
    memcpy(e->digest, digest, 32);
    if (s->used < BC_RELAY_SEEN_COUNT) ++s->used;
    s->next = (s->next + 1) % BC_RELAY_SEEN_COUNT;
    return false;
}

/* A bad inner packet revokes any parts still awaiting transmission. Already
 * transmitted unauthenticated outer frames cannot be recalled. */
static void cancel_train(bc_mesh_t *s, const uint8_t sender[8], const uint8_t id[8])
{
    for (size_t i = 0; i < BC_PENDING; ++i) {
        bc_pending_t *q = s->pending + i;
        if (q->ticket && (q->original_type == BC_PUBLIC || q->original_type == BC_ANNOUNCE) &&
            eq(sender, q->origin, 8) &&
            eq(id, q->stream, 8)) {
            bc_relay_plan_t plan;
            (void)bc_relay_take(&s->relay, q->ticket, 0, s->now, &plan);
            sodium_memzero(q, sizeof *q);
            ++s->counts.cancelled;
        }
    }
}

static bc_relay_result_t schedule(bc_mesh_t *s, const bc_link_t *l,
                                  const uint8_t *raw, size_t len,
                                  const bc_frag_view_t *frag, const uint8_t digest[32],
                                  bool repeat, const bc_packet_t *transit)
{
    const uint8_t original = frag->original_type;
    if (!l->relay || (original && !l->allow_fragment_relay)) return BC_RELAY_DROP;
    bc_relay_meta_t m = {
        .enabled = true, .admitted = true, .verified = !original && (!transit || transit->signature),
        .allow_opaque = transit ? l->allow_direct_relay : l->allow_fragment_relay,
        .directed = transit != NULL, .routed = transit && transit->route,
        .route_valid = transit != NULL, .direct = transit ? l->direct : 0,
        .next_hop = transit ? l->next_hop : 0, .type = raw[1], .ttl = raw[2],
        .original_type = original, .ingress = l->ingress, .links = l->links,
        .central = l->central, .jitter = l->jitter
    };
    bc_relay_plan_t plan;
    bc_relay_result_t result = bc_relay_offer(&s->relay, &m, digest, s->now, &plan);
    /* A repeat may cancel an existing ticket but must never start a fresh
     * transmission after reset, expiry or a change of ingress TTL. */
    if (repeat && result == BC_RELAY_SCHEDULED) {
        (void)bc_relay_take(&s->relay, plan.ticket, 0, s->now, &plan);
        return BC_RELAY_DUPLICATE;
    }
    if (result != BC_RELAY_SCHEDULED && result != BC_RELAY_CANCELLED) return result;
    for (size_t i = 0; i < BC_PENDING; ++i) {
        bc_pending_t *q = s->pending + i;
        if (result == BC_RELAY_CANCELLED && q->ticket == plan.ticket) {
            sodium_memzero(q, sizeof *q);
            ++s->counts.cancelled;
            return result;
        }
        if (result == BC_RELAY_SCHEDULED && !q->ticket) {
            q->ticket = plan.ticket;
            q->eligible = plan.targets;
            q->original_type = original;
            q->len = len;
            memcpy(q->frame, raw, len);
            if (transit) q->directed_order = s->counts.scheduled + 1u;
            if (original || transit) memcpy(q->origin, raw + (raw[0] == 1 ? 14 : 16), 8);
            if (original) memcpy(q->stream, frag->id, 8);
            ++s->counts.scheduled;
            return result;
        }
    }
    if (result == BC_RELAY_SCHEDULED) {
        (void)bc_relay_take(&s->relay, plan.ticket, 0, s->now, &plan);
        ++s->counts.queue_full;
        return BC_RELAY_DROP;
    }
    return result;
}

/* The route contains only intermediate IDs. A trusted next-hop mask is
 * meaningful only when we are one of them. A valid route may be flooded
 * when the successor is unavailable. The relay planner checks mask bounds. */
static bool route_ok(const bc_link_t *l, const bc_packet_t *p)
{
    if (p->route_count > 7) return false;
    bool listed = false;
    for (size_t i = 0; i < p->route_count; ++i) {
        const uint8_t *hop = p->route + 8u * i;
        if (broadcast(hop) || eq(hop, p->sender, 8) || eq(hop, p->recipient, 8)) return false;
        if (eq(hop, l->self, 8)) listed = true;
        for (size_t j = 0; j < i; ++j)
            if (eq(hop, p->route + 8u * j, 8)) return false;
    }
    return !l->next_hop || listed;
}

static bool noise_size(uint8_t type, size_t len)
{
    if (type == TRANSIT_XX) return len == BC_XX_ONE || len == BC_XX_TWO || len == BC_XX_THREE;
    return type == TRANSIT_CIPHER && len > BC_NOISE_OVERHEAD && len <= BC_NOISE_CIPHER_MAX;
}

/* A supplied signature must be verifiable with the existing announcement
 * binding. Unsigned traffic is admitted only by the explicit opaque policy. */
static bool signature_ok(bc_mesh_t *s, const bc_link_t *l, const bc_packet_t *p)
{
    if (!p->signature) return l->allow_direct_relay;
    bc_peer_binding_t *b = binding(s, p->sender);
    return b && b->occupied && bc_verify(&s->work, p, b->signing);
}

/* Fragments travel independently. Inspect complete inner fields in part zero.
 * If only padding remains, verification can already use the bare frame.
 * Nonzero parts carry no inner header. The endpoint checks the full train. */
static bool part_ok(const bc_packet_t *p, const bc_frag_view_t *f, size_t *check_len)
{
    if (f->original_type != TRANSIT_XX && f->original_type != TRANSIT_CIPHER) return false;
    if (f->index) return true;
    const uint8_t *b = f->data;
    size_t n = f->len;
    if (f->total == 1) *check_len = n;
    if ((b[0] != 1 && b[0] != 2) || (n >= 2 && b[1] != f->original_type)) return false;
    if (n >= 11) {
        uint64_t timestamp = 0;
        for (size_t i = 3; i < 11; ++i) timestamp = (timestamp << 8) | b[i];
        if (timestamp != p->timestamp) return false;
    }
    if (n < 12) return true;
    const uint8_t flags = b[11];
    if (!(flags & 1u) || (flags & 0xf0u) || (!!(flags & 8u) != !!p->route) ||
        (b[0] == 1 && p->route)) return false;
    const size_t h = b[0] == 1 ? 14u : 16u;
    if (n < h) return true;
    uint32_t wire = 0;
    for (size_t i = 12; i < h; ++i) wire = (wire << 8) | b[i];
    size_t route = p->route ? 1u + 8u * p->route_count : 0;
    size_t cost = h + 16u + route + ((flags & 2u) ? 64u : 0u);
    if (!wire || wire > BC_FRAME_MAX - cost ||
        (!(flags & 4u) && !noise_size(f->original_type, wire))) return false;
    size_t base = h + 16u + route, bare = cost + wire;
    size_t remaining = f->total - 1u;
    if (bare > n + remaining * BC_FRAG_CHUNK_MAX || n + remaining > bare + 255u ||
        n + remaining > BC_FRAME_MAX) return false;
    if (flags & 4u) {
        size_t width = h - 12u;
        if (wire <= width) return false;
        if (n >= base + width) {
            uint32_t logical = 0;
            for (size_t i = 0; i < width; ++i) logical = (logical << 8) | b[base + i];
            size_t ratio = f->original_type == TRANSIT_CIPHER ? 32u : 1032u;
            if (!noise_size(f->original_type, logical) || logical > (wire - width) * ratio)
                return false;
        }
    }
    if (n >= h + 8 && !eq(b + h, p->sender, 8)) return false;
    if (n >= h + 16 && !eq(b + h + 8, p->recipient, 8)) return false;
    if (route && n > h + 16 && b[h + 16] != p->route_count) return false;
    if (route && n >= h + 16 + route && !eq(b + h + 17, p->route, route - 1)) return false;
    if (n > bare) {
        size_t padded = bare + b[bare];
        if (padded < n + remaining || padded > BC_FRAME_MAX) return false;
        for (size_t i = bare + 1; i < n; ++i) if (b[i] != b[bare]) return false;
    }
    if (remaining && n >= bare) *check_len = bare;
    return true;
}

/* Keep duplicate suppression for a private destination separate from all
 * other recipients and from a copy with a stripped signature. Do not mix
 * mutable TTL, relay route selection or padding into this key. */
static bool transit_digest(bc_mesh_t *s, const bc_decoded_t *d, uint8_t digest[32])
{
    uint8_t material[42];
    material[0] = 0xff;
    material[1] = d->packet.signature ? 1 : 0;
    memcpy(material + 2, d->packet.recipient, 8);
    bool ok = bc_digest(&s->work, d, material + 10) &&
              bc_sha256(material, sizeof material, digest);
    sodium_memzero(material, sizeof material);
    return ok;
}

static bc_rx_status_t forward(bc_mesh_t *s, const bc_link_t *l, const uint8_t *raw,
                              size_t len, const bc_decoded_t *d)
{
    const bc_packet_t *p = &d->packet;
    if (!l->relay || p->ttl <= 1 || !fresh_sender(l, p) ||
        eq(p->recipient, l->self, 8) || eq(p->recipient, p->sender, 8) ||
        !route_ok(l, p)) return BC_REJECTED;
    bc_frag_view_t f = {0};
    size_t check_len = 0;
    if (p->type == BC_FRAGMENT) {
        if (p->signature || !l->allow_direct_relay || !l->allow_fragment_relay ||
            !bc_frag_parse(d->data, d->len, &f) || !part_ok(p, &f, &check_len)) return BC_REJECTED;
    } else if (!noise_size(p->type, d->len)) return BC_REJECTED;
    uint8_t digest[32];
    if (!signature_ok(s, l, p) || !transit_digest(s, d, digest)) return BC_REJECTED;
    if (check_len) {
        /* Copy first because the outer body may be inflated. */
        bc_decoded_t inner;
        memcpy(s->inner, f.data, check_len);
        bool ok = bc_decode(&s->work, s->inner, check_len, &inner) &&
                  noise_size(f.original_type, inner.len) && signature_ok(s, l, &inner.packet);
        sodium_memzero(s->inner, check_len);
        if (!ok) return BC_REJECTED;
    }
    bc_relay_result_t result = schedule(s, l, raw, len, &f, digest, false, p);
    if (result == BC_RELAY_SCHEDULED) return BC_TRANSIT;
    if (result == BC_RELAY_DUPLICATE || result == BC_RELAY_CANCELLED) return BC_DUPLICATE;
    return BC_REJECTED;
}

static bc_rx_status_t receive(bc_mesh_t *s, const bc_link_t *l, const uint8_t *raw,
                              size_t len, bc_rx_t *v)
{
    if (!l || !l->self || !l->ingress || (l->ingress & (l->ingress - 1u)) ||
        ((l->ingress | l->central) & ~l->links) || l->now_ms < s->now ||
        len > BC_LINK_VALUE_MAX) return BC_REJECTED;
    s->now = l->now_ms;
    bc_decoded_t d;
    if (!bc_decode(&s->work, raw, len, &d)) return BC_REJECTED;
    if (!broadcast(d.packet.recipient)) return forward(s, l, raw, len, &d);
    if (!live(l, &d.packet)) return BC_REJECTED;
    uint8_t key[32], outer_key[32];
    bc_frag_view_t f = {0};
    bc_frag_meta_t meta = {0};
    if (d.packet.type == BC_FRAGMENT) {
        if (d.packet.signature || !bc_frag_parse(d.data, d.len, &f) ||
            (f.original_type != BC_ANNOUNCE && f.original_type != BC_PUBLIC) ||
            !bc_digest(&s->work, &d, outer_key)) return BC_REJECTED;
        meta = (bc_frag_meta_t){ .recipient = d.packet.recipient, .timestamp = d.packet.timestamp,
                                 .ttl = d.packet.ttl };
        memcpy(meta.sender, d.packet.sender, 8);
        for (size_t i = 0; i < BC_FINISHED; ++i) {
            const bc_finished_t *e = &s->finished[i];
            if (e->timestamp == meta.timestamp && s->now - e->completed_ms <= BC_FRAG_TIMEOUT_MS &&
                eq(e->sender, meta.sender, 8) && eq(e->stream, f.id, 8)) {
                schedule(s, l, raw, len, &f, outer_key, true, NULL);
                return BC_DUPLICATE;
            }
        }
        size_t n;
        bc_frag_result_t r = bc_frag_push(&s->fragments, &meta, d.data, d.len, s->now,
                                          s->inner, sizeof s->inner, &n);
        if (r < 0) return BC_REJECTED;
        if (r != BC_FRAG_COMPLETE) {
            schedule(s, l, raw, len, &f, outer_key, r == BC_FRAG_DUPLICATE, NULL);
            return r == BC_FRAG_DUPLICATE ? BC_DUPLICATE : BC_INCOMPLETE;
        }
        if (!bc_decode(&s->work, s->inner, n, &d) || d.packet.type != f.original_type ||
            !live(l, &d.packet) || !eq(meta.sender, d.packet.sender, 8) ||
            d.packet.timestamp != meta.timestamp) {
            cancel_train(s, meta.sender, f.id);
            return BC_REJECTED;
        }
        d.packet.ttl = 0;
        v->reassembled = true;
    }
    bc_peer_binding_t *b = NULL;
    if (!authenticate(s, &d, v, &b) || !bc_digest(&s->work, &d, key)) {
        if (f.original_type) cancel_train(s, meta.sender, f.id);
        return BC_REJECTED;
    }
    if (l->allow_peer) {
        uint8_t fp[32];
        const uint8_t *noise = d.packet.type == BC_ANNOUNCE ?
            v->announce.noise_public_key.data : b->noise;
        const uint8_t *signing = d.packet.type == BC_ANNOUNCE ?
            v->announce.signing_public_key.data : b->signing;
        bool accepted = bc_sha256(noise, 32, fp) && l->allow_peer(fp, signing);
        sodium_memzero(fp, sizeof fp);
        if (!accepted) {
            if (f.original_type) cancel_train(s, meta.sender, f.id);
            return BC_REJECTED;
        }
    }
    if (f.original_type) {
        bc_finished_t *e = &s->finished[s->next_finished];
        s->next_finished = (s->next_finished + 1u) % BC_FINISHED;
        e->timestamp = meta.timestamp;
        e->completed_ms = s->now;
        memcpy(e->sender, meta.sender, 8);
        memcpy(e->stream, f.id, 8);
    }
    bool repeat = seen(s, key);
    schedule(s, l, raw, len, &f, f.original_type ? outer_key : key, repeat && !f.original_type, NULL);
    if (repeat) return BC_DUPLICATE;
    v->decoded = d;
    if (d.packet.type == BC_PUBLIC) return BC_RECEIVED;
    if (!b->occupied) {
        memcpy(b->sender, d.packet.sender, 8);
        memcpy(b->signing, v->announce.signing_public_key.data, 32);
        memcpy(b->noise, v->announce.noise_public_key.data, 32);
        b->occupied = true;
    }
    b->latest_announce = d.packet.timestamp;
    b->observed_ms = s->now;
    return BC_DISCOVERED;
}

bc_rx_status_t bc_mesh_ingest(bc_mesh_t *s, const bc_link_t *link, const uint8_t *raw,
                              size_t len, bc_rx_t *view)
{
    if (view) *view = (bc_rx_t){0};
    if (!s) return BC_REJECTED;
    ++s->counts.input;
    bc_rx_t candidate = {0};
    bc_rx_status_t status = view ? receive(s, link, raw, len, &candidate) : BC_REJECTED;
    switch (status) {
    case BC_REJECTED: ++s->counts.dropped; break;
    case BC_INCOMPLETE: ++s->counts.incomplete; break;
    case BC_DUPLICATE: ++s->counts.duplicate; break;
    case BC_DISCOVERED: ++s->counts.announcements; *view = candidate; break;
    case BC_RECEIVED: ++s->counts.messages; *view = candidate; break;
    case BC_TRANSIT: ++s->counts.transit; break;
    }
    return status;
}

bool bc_mesh_poll(bc_mesh_t *s, uint64_t now_ms, uint32_t live_links,
                  uint8_t *raw, size_t cap, size_t *len, uint32_t *targets)
{
    if (len) *len = 0;
    if (targets) *targets = 0;
    if (!s || !raw || !len || !targets || cap < BC_LINK_VALUE_MAX || now_ms < s->now)
        return false;
    s->now = now_ms;
    (void)bc_frag_expire(&s->fragments, now_ms);
    for (size_t i = 0; i < BC_PENDING; ++i) {
        bc_pending_t *q = s->pending + i;
        if (!q->ticket) continue;
        /* Preserve the arrival order of directed traffic from one sender.
         * Independent jitter must not advance a proof or a private text
         * ahead of the final XX flight or interleave successive trains. */
        if (q->directed_order) {
            bool earlier = false;
            for (size_t j = 0; j < BC_PENDING; ++j) {
                const bc_pending_t *other = s->pending + j;
                if (other->directed_order && other->directed_order < q->directed_order &&
                    eq(other->origin, q->origin, 8)) { earlier = true; break; }
            }
            if (earlier) continue;
        }
        bc_relay_plan_t plan;
        bc_relay_result_t r = bc_relay_take(&s->relay, q->ticket, q->eligible & live_links,
                                            now_ms, &plan);
        if (r == BC_RELAY_WAIT) continue;
        if (r == BC_RELAY_SEND) {
            memcpy(raw, q->frame, q->len);
            raw[2] = plan.ttl;
            *len = q->len;
            *targets = plan.targets;
            ++s->counts.emitted;
        } else {
            ++s->counts.queue_expired;
        }
        sodium_memzero(q, sizeof *q);
        if (r == BC_RELAY_SEND) return true;
    }
    return false;
}

void bc_mesh_disconnect(bc_mesh_t *s, uint32_t mask)
{
    if (s) for (size_t i = 0; i < BC_PENDING; ++i) s->pending[i].eligible &= ~mask;
}

void bc_mesh_cancel(bc_mesh_t *s)
{
    if (!s) return;
    sodium_memzero(s->pending, sizeof s->pending);
    bc_relay_reset(&s->relay);
}

void bc_mesh_clear(bc_mesh_t *s)
{
    if (s) sodium_memzero(s, sizeof *s);
}

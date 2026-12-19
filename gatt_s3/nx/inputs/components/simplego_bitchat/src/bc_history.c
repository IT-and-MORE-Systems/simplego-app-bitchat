// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_history.h"
#include "bc_crypto.h"
#include "bc_primitives.h"
#include <string.h>

/* Link-local signed public gossip only. Per-session keys and private
 * application traffic have no representation in the cache. */
enum {
    FLAG_RSR = 16, REQUEST_P = 7, MAX_FILTER = 1024,
    MAX_SYNC_FRAME = 1200, ANSWER_WINDOW = 5000, ANSWER_CAP = 8
};
_Static_assert(BC_HISTORY_ITEMS <= 32, "bitmask capacity");
_Static_assert(sizeof(bc_history_t) <= 20 * 1024, "history budget");
_Static_assert(BC_WORK_ARENA >= BC_PRIMITIVE_MAX, "ID hash scratch");

static bool eq(const uint8_t *a, const uint8_t *b, size_t n)
{
    return sodium_memcmp(a, b, n) == 0;
}

static bool broadcast(const uint8_t *id)
{
    static const uint8_t all[8] = {255,255,255,255,255,255,255,255};
    return !id || eq(id, all, 8);
}

static bool fresh(uint64_t stamp, uint64_t utc, uint64_t lifetime)
{
    return stamp && utc && (stamp > utc ? stamp - utc <= BC_LIVE_SKEW_MS
                                         : utc - stamp <= lifetime);
}

static const bc_peer_binding_t *bound(const bc_mesh_t *s, const uint8_t id[8])
{
    for (size_t i = 0; i < BC_PEERS; ++i) {
        const bc_peer_binding_t *b = s->bindings + i;
        if (b->occupied && eq(b->sender, id, 8)) return b;
    }
    return NULL;
}

static bc_history_peer_t *slot(bc_history_t *h, const bc_link_t *l, const uint8_t *peer)
{
    if (!h || !l || !l->self || !l->utc_ms || broadcast(peer) ||
        eq(peer, l->self, 8) || !(l->ingress & l->links)) return NULL;
    for (unsigned i = 0; i < BC_HISTORY_LINKS; ++i) {
        if (l->ingress == (1u << i)) return h->link + i;
    }
    return NULL;
}

static bool allowed(const bc_link_t *l, const bc_peer_binding_t *b)
{
    if (!l->allow_peer) return true;
    uint8_t fp[32];
    bool ok = bc_sha256(b->noise, 32, fp) && l->allow_peer(fp, b->signing);
    sodium_memzero(fp, sizeof fp);
    return ok;
}

static bool neighbor(const bc_mesh_t *s, const bc_link_t *l, const uint8_t *peer)
{
    if (!s || s->now > l->now_ms) return false;
    const bc_peer_binding_t *b = bound(s, peer);
    return bc_mesh_reachable(b, l->now_ms) && allowed(l, b);
}

static bool same_peer(const bc_history_peer_t *ps, const uint8_t peer[8], uint32_t gen)
{
    return gen && ps->generation == gen && eq(ps->peer, peer, 8);
}

static void bind_slot(bc_history_peer_t *ps, const uint8_t peer[8], uint32_t gen)
{
    if (same_peer(ps, peer, gen)) return;
    sodium_memzero(ps, sizeof *ps);
    ps->generation = gen;
    memcpy(ps->peer, peer, 8);
}

static uint64_t read_be(const uint8_t *p, size_t n)
{
    uint64_t x = 0;
    for (size_t i = 0; i < n; ++i) x = (x << 8) | p[i];
    return x;
}

static void write_be(uint8_t *p, size_t n, uint64_t x)
{
    while (n) {
        p[--n] = (uint8_t)x;
        x >>= 8;
    }
}

/* PacketIdUtil uses a different field order from the local relay digest.
 * Both shipping GCS mappers clear the high bit of the second digest. */
static bool gcs_hash(bc_wire_work_t *work, const bc_decoded_t *d, uint64_t *result)
{
    if (d->len > BC_PRIMITIVE_MAX - 17u) return false;
    uint8_t *v = work->scratch.arena, id[32], hash[32];
    v[0] = d->packet.type;
    memcpy(v + 1, d->packet.sender, 8);
    write_be(v + 9, 8, d->packet.timestamp);
    memcpy(v + 17, d->data, d->len);
    bool ok = bc_sha256(v, 17u + d->len, id) && bc_sha256(id, 16, hash);
    if (ok) *result = read_be(hash, 8) & UINT64_C(0x7fffffffffffffff);
    sodium_memzero(v, 17u + d->len);
    sodium_memzero(hash, sizeof hash);
    sodium_memzero(id, sizeof id);
    return ok;
}

static void discard(bc_history_t *h, size_t i)
{
    /* A replacement cannot inherit pending reply bits from an old entry. */
    for (size_t j = 0; j < BC_HISTORY_LINKS; ++j) h->link[j].todo &= ~(1u << i);
    sodium_memzero(h->item + i, sizeof h->item[i]);
}

static void prune(bc_history_t *h, uint64_t utc)
{
    for (size_t i = 0; i < BC_HISTORY_ITEMS; ++i) {
        bc_history_item_t *e = h->item + i;
        uint64_t age = e->raw[1] == BC_ANNOUNCE ? BC_REACHABLE_MS : BC_LIVE_SKEW_MS;
        if (e->len && !fresh(e->stamp, utc, age)) discard(h, i);
    }
}

void bc_history_expire(bc_history_t *h, uint64_t utc)
{
    if (!h) return;
    sodium_memzero(h->input, sizeof h->input);
    prune(h, utc);
}

/* Honor revoked bindings before exposing either a cache-membership hint
 * or a full packet to another peer. Owner clears all state on local rekey. */
static bool available(const bc_mesh_t *s, const bc_link_t *l, const bc_history_item_t *e)
{
    if (eq(e->sender, l->self, 8)) return true;
    const bc_peer_binding_t *b = bound(s, e->sender);
    return b && eq(e->signing, b->signing, 32) && allowed(l, b) &&
           (e->raw[1] != BC_ANNOUNCE || e->stamp == b->latest_announce);
}

/* Only store a verified public frame. For authored text the local signing
 * key comes from the owner's previously verified self-announcement. */
static const uint8_t *signer(const bc_history_t *h, bc_mesh_t *s, const bc_decoded_t *d)
{
    const bc_packet_t *p = &d->packet;
    const bc_peer_binding_t *b = bound(s, p->sender);
    if (p->type == BC_ANNOUNCE) {
        bc_announce_t a;
        uint8_t sender[8];
        if (!bc_announce_decode(d->data, d->len, &a) ||
            !bc_peer_id(a.noise_public_key.data, sender) || !eq(sender, p->sender, 8) ||
            (b && (p->timestamp < b->latest_announce ||
                   !eq(b->noise, a.noise_public_key.data, 32) ||
                   !eq(b->signing, a.signing_public_key.data, 32)))) return NULL;
        return a.signing_public_key.data;
    }
    bc_text_t text;
    if (p->type != BC_PUBLIC || !bc_public_decode(d->data, d->len, &text)) return NULL;
    if (b) return b->signing;
    for (size_t i = 0; i < BC_HISTORY_ITEMS; ++i) {
        const bc_history_item_t *e = h->item + i;
        if (e->len && e->raw[1] == BC_ANNOUNCE && eq(e->sender, p->sender, 8)) return e->signing;
    }
    return NULL;
}

bool bc_history_note(bc_history_t *h, bc_mesh_t *s, const uint8_t *raw,
                     size_t len, uint64_t utc)
{
    if (!h || !s || !raw || !utc || len > BC_LINK_VALUE_MAX) return false;
    bc_decoded_t d;
    const bc_packet_t *p = &d.packet;
    if (!bc_decode(&s->work, raw, len, &d) || !p->signature || p->route ||
        broadcast(p->sender) || !broadcast(p->recipient) ||
        !fresh(p->timestamp, utc, p->type == BC_ANNOUNCE ? BC_REACHABLE_MS : BC_LIVE_SKEW_MS))
        return false;
    prune(h, utc);
    const uint8_t *pk = signer(h, s, &d);
    uint64_t hash;
    if (!pk || !bc_verify(&s->work, p, pk) || !gcs_hash(&s->work, &d, &hash)) return false;
    size_t dst = 0;
    for (size_t i = 0; i < BC_HISTORY_ITEMS; ++i) {
        bc_history_item_t *e = h->item + i;
        if (e->len && e->hash == hash) return false;
        if (e->len && p->type == BC_ANNOUNCE && e->raw[1] == BC_ANNOUNCE &&
            eq(e->sender, p->sender, 8)) {
            if (e->stamp > p->timestamp || !eq(e->signing, pk, 32)) return false;
            dst = i;
            break;
        }
        if (e->stamp < h->item[dst].stamp) dst = i;
    }
    /* The selected eviction victim may itself own pk. */
    uint8_t key[32];
    memcpy(key, pk, 32);
    discard(h, dst);
    bc_history_item_t *e = h->item + dst;
    e->hash = hash;
    e->stamp = p->timestamp;
    memcpy(e->sender, p->sender, 8);
    memcpy(e->signing, key, sizeof key);
    sodium_memzero(key, sizeof key);
    e->len = (uint16_t)len;
    memcpy(e->raw, raw, len);
    return true;
}

static uint32_t bucket(uint64_t hash, uint32_t m)
{
    uint32_t v = (uint32_t)(hash % m);
    return v ? v : 1;
}

static void bit(uint8_t *v, size_t *at, bool one)
{
    if (one) v[*at / 8] |= (uint8_t)(128u >> (*at % 8));
    ++*at;
}

#define FILTER_BYTES ((BC_HISTORY_ITEMS * (REQUEST_P + 2u) + 7u) / 8u)
#define REQUEST_BYTES (14u + FILTER_BYTES + 4u + 11u)

/* With n items and M = n * 128, the total unary quotient is below n.
 * The stream therefore fits n * (P + 2) bits, even before deduplication. */
static size_t request_payload(const bc_history_t *h, uint8_t v[REQUEST_BYTES], uint64_t utc)
{
    uint32_t values[BC_HISTORY_ITEMS];
    size_t used = 0;
    uint32_t n = 0;
    for (size_t i = 0; i < BC_HISTORY_ITEMS; ++i) n += h->item[i].len != 0;
    uint32_t m = n ? n << REQUEST_P : 1;
    for (size_t i = 0; i < BC_HISTORY_ITEMS; ++i) {
        if (!h->item[i].len) continue;
        uint32_t value = bucket(h->item[i].hash, m);
        size_t pos = 0;
        while (pos < used && values[pos] < value) ++pos;
        if (pos < used && values[pos] == value) continue;
        if (pos < used) memmove(values + pos + 1, values + pos, sizeof *values * (used - pos));
        values[pos] = value;
        ++used;
    }
    memset(v, 0, REQUEST_BYTES);
    v[0] = 1; v[2] = 1; v[3] = REQUEST_P;
    v[4] = 2; v[6] = 4;
    write_be(v + 7, 4, m);
    v[11] = 3;
    size_t bits = 0;
    uint32_t last = 0;
    for (size_t i = 0; i < used; ++i) {
        uint32_t x = values[i] - last - 1;
        last = values[i];
        for (uint32_t q = x >> REQUEST_P; q; --q) bit(v + 14, &bits, true);
        bit(v + 14, &bits, false);
        for (unsigned b = REQUEST_P; b; --b) bit(v + 14, &bits, !!(x & (1u << (b - 1))));
    }
    v[13] = (uint8_t)((bits + 7) / 8);
    size_t end = 14u + v[13];
    v[end] = 4; v[end + 2] = 1; v[end + 3] = 3;
    v[end + 4] = 5; v[end + 6] = 8;
    write_be(v + end + 7, 8, utc > BC_LIVE_SKEW_MS ? utc - BC_LIVE_SKEW_MS : 0);
    return end + 15;
}

bool bc_history_request(bc_history_t *h, bc_mesh_t *s, const bc_link_t *l,
                        const uint8_t peer[8], const uint8_t sk[64],
                        uint8_t *out, size_t cap, size_t *written)
{
    if (!written) return false;
    *written = 0;
    if (!slot(h, l, peer) || !neighbor(s, l, peer) || !sk || !out) return false;
    bc_history_expire(h, l->utc_ms);
    for (size_t i = 0; i < BC_HISTORY_ITEMS; ++i) {
        if (h->item[i].len && !available(s, l, h->item + i)) discard(h, i);
    }
    uint8_t data[REQUEST_BYTES], sig[64];
    bc_packet_t p = {.version = 1, .type = BC_SYNC, .timestamp = l->utc_ms, .sender = l->self,
                     .recipient = peer, .wire_payload = data,
                     .wire_len = request_payload(h, data, l->utc_ms)};
    if (!bc_sign(&s->work, &p, sk, sig)) return false;
    p.signature = sig;
    return bc_encode(&p, false, out, cap, written);
}

void bc_history_sent(bc_history_t *h, const bc_link_t *l, const uint8_t peer[8],
                     uint32_t gen)
{
    bc_history_peer_t *ps = slot(h, l, peer);
    if (!ps || !gen) return;
    bind_slot(ps, peer, gen);
    ps->asked = l->now_ms;
    ps->open = true;
}

typedef struct {
    const uint8_t *data;
    size_t len;
    uint64_t since;
    uint32_t m;
    uint8_t p, types;
} request_t;

static bool parse(request_t *r, const uint8_t *v, size_t n)
{
    *r = (request_t){.types = 3};
    unsigned fields = 0;
    while (n) {
        if (n < 3) return false;
        uint8_t tag = v[0];
        size_t len = (size_t)read_be(v + 1, 2);
        v += 3;
        n -= 3;
        if (!tag || tag > 6 || (fields & (1u << tag)) || len > n) return false;
        fields |= 1u << tag;
        switch (tag) {
        case 1:
            if (len != 1 || !v[0] || v[0] > 32) return false;
            r->p = v[0];
            break;
        case 2:
            if (len != 4) return false;
            r->m = (uint32_t)read_be(v, 4);
            break;
        case 3:
            if (len > MAX_FILTER) return false;
            r->data = v;
            r->len = len;
            break;
        case 4:
            if (!len || len > 8) return false;
            r->types = v[0] & 3u;
            break;
        case 5:
            if (len != 8) return false;
            r->since = read_be(v, 8);
            break;
        case 6:
            /* No local fragment history. Never broaden a targeted request. */
            return false;
        }
        n -= len;
        v += len;
    }
    return r->p && r->m && r->data && r->types && ((r->m == 1) == (r->len == 0));
}

static bool one(const uint8_t *v, size_t i)
{
    return !!(v[i / 8] & (128u >> (i % 8)));
}

/* Streaming comparison. Never allocate a decoded set, shift a 32-bit
 * quantity by a wire-controlled width, or answer a malformed filter. */
static bool difference(const bc_history_t *h, const request_t *r, uint32_t *mask)
{
    uint32_t want = 0, values[BC_HISTORY_ITEMS] = {0};
    for (size_t i = 0; i < BC_HISTORY_ITEMS; ++i) {
        const bc_history_item_t *e = h->item + i;
        if (!e->len) continue;
        if (e->raw[1] == BC_ANNOUNCE ? !(r->types & 1u) :
            (!(r->types & 2u) || e->stamp < r->since)) continue;
        values[i] = bucket(e->hash, r->m);
        want |= 1u << i;
    }
    uint64_t acc = 0;
    const size_t bits = r->len * 8u;
    size_t pos = 0;
    while (pos < bits) {
        size_t first = pos;
        while (pos < bits && one(r->data, pos)) ++pos;
        if (pos == bits) return false;
        uint64_t q = pos - first;
        ++pos;
        if (bits - pos < r->p) {
            if (bits - first > 7 || q || !acc) return false;
            while (pos < bits) if (one(r->data, pos++)) return false;
            break;
        }
        uint64_t rem = 0;
        for (unsigned j = 0; j < r->p; ++j) rem = rem * 2 + one(r->data, pos++);
        acc += (q << r->p) + rem + 1;
        if (acc >= r->m) {
            /* For P below 7, all-zero fill can look like unit deltas. */
            if (first == 0 || bits - first > 7 || q || rem) return false;
            while (pos < bits) if (one(r->data, pos++)) return false;
            break;
        }
        for (size_t i = 0; i < BC_HISTORY_ITEMS; ++i) {
            if (values[i] == acc) want &= ~(1u << i);
        }
    }
    *mask = want;
    return true;
}

static bc_rx_status_t request(bc_history_t *h, bc_mesh_t *s, const bc_link_t *l,
                              const uint8_t *peer, uint32_t gen, bc_history_peer_t *ps,
                              const bc_decoded_t *d)
{
    const bc_packet_t *p = &d->packet;
    const bc_peer_binding_t *b = bound(s, peer);
    if (!b || p->rsr || !eq(peer, p->sender, 8) || !p->signature ||
        (!broadcast(p->recipient) && !eq(p->recipient, l->self, 8))) return BC_REJECTED;
    if (same_peer(ps, peer, gen) && ps->rate) {
        if (p->timestamp <= ps->stamp) return BC_DUPLICATE;
        if (l->now_ms < ps->answered || l->now_ms - ps->answered < ANSWER_WINDOW)
            return BC_REJECTED;
    }
    request_t r;
    if (!bc_verify(&s->work, p, b->signing) || !parse(&r, d->data, d->len)) return BC_REJECTED;
    bc_history_expire(h, l->utc_ms);
    uint32_t todo;
    if (!difference(h, &r, &todo)) return BC_REJECTED;
    bind_slot(ps, peer, gen);
    ps->stamp = p->timestamp;
    ps->rate = true;
    ps->answered = l->now_ms;
    ps->sent = 0;
    ps->todo = todo;
    return BC_INCOMPLETE;
}

static bool solicited(const bc_history_peer_t *ps, const bc_link_t *l,
                      const uint8_t *peer, uint32_t gen)
{
    return same_peer(ps, peer, gen) && ps->open && l->now_ms >= ps->asked &&
           l->now_ms - ps->asked < BC_HISTORY_INTERVAL_MS;
}

bc_rx_status_t bc_history_receive(bc_history_t *h, bc_mesh_t *s,
                                  const bc_link_t *l, const uint8_t peer[8],
                                  uint32_t gen, const uint8_t *raw,
                                  size_t len, bc_rx_t *view)
{
    if (!view) return BC_REJECTED;
    *view = (bc_rx_t){0};
    bc_decoded_t d;
    const bc_packet_t *p = &d.packet;
    if (!h || !s || !l || !l->self || !raw || len > BC_LINK_VALUE_MAX ||
        !bc_decode(&s->work, raw, len, &d) || p->ttl || p->route ||
        !fresh(p->timestamp, l->utc_ms, BC_LIVE_SKEW_MS)) return BC_REJECTED;
    bc_link_t local = *l;
    local.relay = false;
    bc_history_peer_t *ps = slot(h, l, peer);
    bool parts = p->type == BC_FRAGMENT;
    if (parts) {
        bc_frag_view_t f;
        if (p->signature || !bc_frag_parse(d.data, d.len, &f)) return BC_REJECTED;
        if (!p->rsr && f.original_type != BC_SYNC)
            return bc_mesh_ingest(s, &local, raw, len, view);
        if (!ps || !gen || f.total > 32 || !neighbor(s, l, peer)) return BC_REJECTED;
        if (p->rsr) {
            if (!solicited(ps, l, peer, gen) || !broadcast(p->recipient) ||
                (f.original_type != BC_PUBLIC && f.original_type != BC_ANNOUNCE))
                return BC_REJECTED;
        } else if (!eq(p->sender, peer, 8) ||
                   (!broadcast(p->recipient) && !eq(l->self, p->recipient, 8))) return BC_REJECTED;
        bc_frag_meta_t meta = {.timestamp = p->timestamp, .recipient = p->recipient,
                               .scope = ((uint64_t)gen << 32) | l->ingress, .rsr = p->rsr};
        memcpy(meta.sender, p->sender, 8);
        size_t n;
        bc_frag_result_t fr = bc_frag_push(&s->fragments, &meta, d.data, d.len,
                                            l->now_ms, s->inner, sizeof s->inner, &n);
        if (fr == BC_FRAG_DUPLICATE) return BC_DUPLICATE;
        if (fr == BC_FRAG_STORED) return BC_INCOMPLETE;
        if (fr != BC_FRAG_COMPLETE || n > (meta.rsr ? BC_LINK_VALUE_MAX : MAX_SYNC_FRAME) ||
            !bc_decode(&s->work, s->inner, n, &d) ||
            p->type != f.original_type || p->timestamp != meta.timestamp ||
            !eq(p->sender, meta.sender, 8) || p->route || p->ttl ||
            (!!meta.recipient != !!p->recipient) ||
            (p->recipient && !eq(meta.recipient, p->recipient, 8))) return BC_REJECTED;
        raw = s->inner;
        len = n;
    }
    if (!ps || !gen || !neighbor(s, l, peer)) return BC_REJECTED;
    if (p->type == BC_SYNC) return request(h, s, l, peer, gen, ps, &d);
    if ((!parts && !p->rsr) || !solicited(ps, l, peer, gen) ||
        (p->type != BC_ANNOUNCE && p->type != BC_PUBLIC) || !broadcast(p->recipient) ||
        len > sizeof h->input ||
        (p->type == BC_ANNOUNCE && !fresh(p->timestamp, l->utc_ms, BC_REACHABLE_MS)))
        return BC_REJECTED;
    /* RSR is excluded from the signature. Clear only on a private copy
     * after eligibility checks, and use the exact same authentication and
     * duplicate checks as live public traffic. Keep forwarding disabled. */
    memcpy(h->input, raw, len);
    h->input[11] &= (uint8_t)~FLAG_RSR;
    bc_rx_status_t status = bc_mesh_ingest(s, &local, h->input, len, view);
    if (status == BC_RECEIVED || status == BC_DISCOVERED) {
        view->decoded.packet.rsr = true;
        view->reassembled = parts;
    }
    return status;
}

bool bc_history_poll(bc_history_t *h, bc_mesh_t *s, const bc_link_t *l,
                     const uint8_t peer[8], uint32_t gen, uint8_t *out,
                     size_t cap, size_t *written)
{
    if (!written) return false;
    *written = 0;
    bc_history_peer_t *ps = slot(h, l, peer);
    if (!ps || !gen || !out || !same_peer(ps, peer, gen) || !ps->todo ||
        ps->sent >= ANSWER_CAP || l->now_ms < ps->answered ||
        l->now_ms - ps->answered >= ANSWER_WINDOW ||
        (ps->sent && (l->now_ms < ps->last_tx || l->now_ms - ps->last_tx < BC_HISTORY_REPLY_GAP_MS)) ||
        !neighbor(s, l, peer)) return false;
    bc_history_expire(h, l->utc_ms);
    while (ps->todo) {
        size_t best = BC_HISTORY_ITEMS;
        for (size_t i = 0; i < BC_HISTORY_ITEMS; ++i) {
            if (!(ps->todo & (1u << i))) continue;
            const bc_history_item_t *e = h->item + i;
            if (best == BC_HISTORY_ITEMS || e->raw[1] < h->item[best].raw[1] ||
                (e->raw[1] == h->item[best].raw[1] && e->stamp < h->item[best].stamp)) best = i;
        }
        if (best == BC_HISTORY_ITEMS) { ps->todo = 0; return false; }
        ps->todo &= ~(1u << best);
        const bc_history_item_t *e = h->item + best;
        if (!e->len || e->len > cap || e->len > BC_LINK_VALUE_MAX || eq(e->sender, peer, 8))
            continue;
        if (!available(s, l, e)) {
            discard(h, best);
            continue;
        }
        bc_decoded_t d;
        if (!bc_decode(&s->work, e->raw, e->len, &d) ||
            !bc_verify(&s->work, &d.packet, e->signing)) continue;
        memcpy(out, e->raw, e->len);
        out[2] = 0;
        out[11] |= FLAG_RSR;
        *written = e->len;
        ++ps->sent;
        ps->last_tx = l->now_ms;
        return true;
    }
    return false;
}

void bc_history_clear(bc_history_t *h)
{
    if (h) sodium_memzero(h, sizeof *h);
}

// SPDX-License-Identifier: AGPL-3.0-only
#include "pm.h"
#include "bc_diag.h"
#include "bc_crypto.h"
#include "bc_primitives.h"
#include <string.h>

_Static_assert(BC_SESSION_COUNT >= 1 && BC_SESSION_COUNT <= 8, "session profile");
_Static_assert(sizeof(bc_direct_t) <= 8192, "internal session state cap");
_Static_assert(BC_DIRECT_FRAME >= BC_PRIVATE_MAX + BC_NOISE_OVERHEAD + 30, "private output");

static const uint8_t zero[32];

static bool equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    return sodium_memcmp(a, b, n) == 0;
}

/* Lexical order of public mesh IDs. Compare all bytes in wire order. */
static bool smaller(const uint8_t a[8], const uint8_t b[8])
{
    unsigned less = 0, greater = 0;
    for (size_t i = 0; i < 8; ++i) {
        unsigned lt = ((unsigned)a[i] - (unsigned)b[i]) >> 8 & 1u;
        unsigned gt = ((unsigned)b[i] - (unsigned)a[i]) >> 8 & 1u;
        less |= lt & (greater ^ 1u);
        greater |= gt & (less ^ 1u);
    }
    return less != 0;
}

void bc_direct_clear(bc_direct_t *db, bc_direct_cache_t *cache)
{
    if (db) sodium_memzero(db, sizeof *db);
    if (cache) sodium_memzero(cache, sizeof *cache);
}

void bc_direct_event_clear(bc_direct_event_t *event)
{
    if (event) sodium_memzero(event, sizeof *event);
}

bool bc_fingerprint(const uint8_t x25519_public[32], uint8_t out[32])
{
    if (!out) return false;
    if (!x25519_public || equal(x25519_public, zero, 32)) {
        sodium_memzero(out, 32);
        return false;
    }
    return bc_sha256(x25519_public, 32, out);
}

bool bc_direct_init(bc_direct_t *db, const uint8_t local[32], const uint8_t signing[32])
{
    if (!db) return false;
    bc_direct_clear(db, NULL);
    if (!signing || equal(signing, zero, 32) || !bc_fingerprint(local, db->fingerprint))
        return false;
    /* Never reuse a generation just because the radio restarted. A fresh
     * per-start origin supplements mandatory queue invalidation on stop. */
    uint8_t seed[32];
    if (!bc_random32(seed)) {
        sodium_memzero(seed, sizeof seed);
        bc_direct_clear(db, NULL);
        return false;
    }
    memcpy(&db->serial, seed, sizeof db->serial);
    db->serial &= UINT64_MAX >> 1;
    sodium_memzero(seed, sizeof seed);
    memcpy(db->local, local, 32);
    memcpy(db->signing, signing, 32);
    db->initialized = true;
    return true;
}

static const bc_session_t *lookup(const bc_direct_t *db, const uint8_t fp[32])
{
    if (!db || !db->initialized || !fp) return NULL;
    for (size_t i = 0; i < BC_SESSION_COUNT; ++i) {
        const bc_session_t *p = db->slots + i;
        if (p->used && equal(p->fingerprint, fp, 32)) return p;
    }
    return NULL;
}

static bc_session_t *select_slot(bc_direct_t *db, const uint8_t fp[32], bool create)
{
    bc_session_t *empty = NULL;
    for (size_t i = 0; i < BC_SESSION_COUNT; ++i) {
        bc_session_t *p = db->slots + i;
        if (p->used && equal(p->fingerprint, fp, 32)) return p;
        if (!p->used && !empty) empty = p;
    }
    if (!create) return NULL;
    if (!empty) ++db->counts.full;
    return empty;
}

static bc_noise_t *pending(bc_session_t *p)
{
    return &p->bank[1u - p->active];
}

static void discard_candidate(bc_session_t *p)
{
    bc_noise_clear(pending(p));
    p->started = 0;
    if (!bc_noise_ready(&p->bank[p->active])) sodium_memzero(p, sizeof *p);
}

void bc_direct_forget(bc_direct_t *db, const uint8_t fp[32])
{
    if (!db || !db->initialized || !fp) return;
    bc_session_t *p = select_slot(db, fp, false);
    if (p) sodium_memzero(p, sizeof *p);
}

bool bc_direct_matches(const bc_direct_t *db, const uint8_t fp[32], uint64_t generation,
                       const uint8_t independent_fp[32])
{
    const bc_session_t *p = lookup(db, fp);
    return p && generation && p->generation == generation && independent_fp &&
           bc_noise_ready(&p->bank[p->active]) && equal(p->fingerprint, independent_fp, 32);
}

bool bc_direct_has_signing_proof(const bc_direct_t *db, const uint8_t fp[32],
                                 uint64_t generation)
{
    const bc_session_t *p = lookup(db, fp);
    return p && generation && p->generation == generation && p->peer_state &&
           bc_noise_ready(&p->bank[p->active]);
}

bool bc_direct_renew_due(const bc_direct_t *db, const uint8_t fp[32], uint64_t now_ms)
{
    const bc_session_t *p = lookup(db, fp);
    return p && now_ms >= db->now && bc_noise_ready(&p->bank[p->active]) &&
           (now_ms - p->born >= BC_RENEW_MS ||
            p->bank[p->active].state.transport.next >= BC_RENEW_SENDS);
}

bool bc_direct_tick(bc_direct_t *db, uint64_t now_ms)
{
    if (!db || !db->initialized || now_ms < db->now) return false;
    db->now = now_ms;
    for (size_t i = 0; i < BC_SESSION_COUNT; ++i) {
        bc_session_t *p = &db->slots[i];
        if (!p->used) continue;
        bc_noise_t *old = &p->bank[p->active], *h = pending(p);
        if (bc_noise_ready(old) && now_ms - p->born >= BC_SESSION_AGE_MS) {
            bc_noise_clear(old);
            p->generation = 0;
            p->peer_state = false;
            ++db->counts.expired;
        }
        if (h->phase != BC_XX_OFF && now_ms - p->started >=
            (h->initiator ? BC_XX_WAIT2_MS : BC_XX_WAIT3_MS)) {
            ++db->counts.timed_out;
            discard_candidate(p);
        } else if (h->phase == BC_XX_OFF && !bc_noise_ready(old)) {
            sodium_memzero(p, sizeof *p);
        }
    }
    return true;
}

static bool allow(bc_rate_t *r, uint64_t now, uint64_t interval, unsigned max)
{
    if (!r->count || now - r->start >= interval) {
        r->start = now;
        r->count = 0;
    }
    if (r->count >= max) return false;
    ++r->count;
    return true;
}

static const bc_peer_binding_t *binding(const bc_mesh_t *mesh, const uint8_t id[8])
{
    for (size_t i = 0; i < BC_PEERS; ++i) {
        const bc_peer_binding_t *b = mesh->bindings + i;
        if (b->occupied && equal(b->sender, id, 8)) return b;
    }
    return NULL;
}

static bool start(bc_direct_t *db, const bc_mesh_t *mesh, bc_session_t *p,
                  const bc_peer_binding_t *b, const uint8_t fp[32],
                  const uint8_t *sk, bool initiate, const bc_link_t *policy)
{
    if (!b || !p ||
        (p->used && !equal(b->signing, p->signing, 32))) return false;
    if (!allow(&db->per_peer[b - mesh->bindings], db->now, 60000, 10) ||
        !allow(&db->handshakes, db->now, 60000, 30)) {
        ++db->counts.rate_limited;
        return false;
    }
    uint8_t pk[32], loan[32] = {0};
    if (!sk && !initiate && policy && policy->unseal_x &&
        policy->unseal_x(policy->unseal_ctx, loan)) sk = loan;
    bool valid = sk && !equal(sk, zero, 32) && bc_x_public(sk, pk) &&
                 equal(pk, db->local, 32) && bc_noise_init(pending(p), initiate, sk, b->noise);
    sodium_memzero(loan, sizeof loan);
    sodium_memzero(pk, sizeof pk);
    if (!valid) {
        discard_candidate(p);
        return false;
    }
    p->used = true;
    p->started = db->now;
    memcpy(p->fingerprint, fp, 32);
    memcpy(p->signing, b->signing, 32);
    return true;
}

/* Apple-compatible unsigned directed envelope. Noise protects the contents.
 * Pinning and the session proof bind the remote identity independently. */
static bool wrap(const bc_direct_t *db, const bc_session_t *p, uint8_t type,
                 uint64_t utc, const uint8_t *data, size_t n, bc_direct_frame_t *frame)
{
    bc_packet_t packet = {
        .version = 1, .type = type, .ttl = 7, .timestamp = utc,
        .sender = db->fingerprint, .recipient = p->fingerprint,
        .wire_payload = data, .wire_len = n
    };
    return bc_encode(&packet, true, frame->bytes, sizeof frame->bytes, &frame->len);
}

static bool write_flight(bc_direct_t *db, bc_session_t *p, uint64_t utc,
                         bc_direct_frame_t *frame)
{
    uint8_t data[BC_XX_TWO];
    size_t n = 0;
    bool ok = bc_noise_write(pending(p), NULL, 0, data, sizeof data, &n) &&
              wrap(db, p, BC_HANDSHAKE, utc, data, n, frame);
    sodium_memzero(data, sizeof data);
    if (!ok) discard_candidate(p);
    return ok;
}

bool bc_direct_begin(bc_direct_t *db, const bc_mesh_t *mesh, const uint8_t fp[32],
                     const uint8_t sk[32], uint64_t now_ms, uint64_t utc_ms,
                     bc_direct_frame_t *first)
{
    if (!first) return false;
    sodium_memzero(first, sizeof *first);
    if (!bc_direct_tick(db, now_ms) || !mesh || !fp || !utc_ms ||
        equal(fp, db->fingerprint, 8)) return false;
    const bc_peer_binding_t *b = binding(mesh, fp);
    uint8_t check[32];
    bool valid = b && bc_fingerprint(b->noise, check) && equal(check, fp, 32);
    sodium_memzero(check, sizeof check);
    if (!valid) return false;
    bc_session_t *p = select_slot(db, fp, true);
    return p && pending(p)->phase == BC_XX_OFF && start(db, mesh, p, b, fp, sk, true, NULL) &&
           write_flight(db, p, utc_ms, first);
}

static bool pack(bc_direct_t *db, bc_session_t *p, const bc_private_t *item,
                 uint64_t utc, bc_direct_frame_t *out)
{
    bc_noise_t *s = &p->bank[p->active];
    if (!bc_noise_ready(s) || s->state.transport.next >= 1000000000u) return false;
    uint8_t plain[BC_PRIVATE_MAX], cipher[BC_PRIVATE_MAX + BC_NOISE_OVERHEAD];
    size_t n = 0, len = 0;
    bool ok = bc_private_encode(item, plain, sizeof plain, &n) &&
              bc_noise_seal(s, plain, n, cipher, sizeof cipher, &len) &&
              wrap(db, p, BC_ENCRYPTED, utc, cipher, len, out);
    sodium_memzero(plain, sizeof plain);
    sodium_memzero(cipher, sizeof cipher);
    if (ok) ++db->counts.sent;
    return ok;
}

static bool send_state(bc_direct_t *db, bc_session_t *p, uint64_t utc, bc_direct_frame_t *out)
{
    bc_private_t state = {
        .type = BC_PRIVATE_PEER_STATE, .capabilities = db->media ? PM_BIT : 0, .signing_public_key = {db->signing, 32}
    };
    return pack(db, p, &state, utc, out);
}

bool bc_direct_send(bc_direct_t *db, const uint8_t fp[32], uint64_t generation,
                    const bc_private_t *item, uint64_t now_ms, uint64_t utc_ms,
                    bc_direct_frame_t *wire)
{
    if (!wire) return false;
    sodium_memzero(wire, sizeof *wire);
    if (!bc_direct_tick(db, now_ms) || !utc_ms || !fp || !generation || !item ||
        item->type == BC_PRIVATE_PEER_STATE) return false;
    bc_session_t *p = select_slot(db, fp, false);
    return p && generation == p->generation && pack(db, p, item, utc_ms, wire);
}

static bc_direct_result_t promote(bc_direct_t *db, bc_session_t *p, uint64_t utc,
                                  bc_direct_event_t *event)
{
    bc_noise_t *next = pending(p);
    uint8_t proof[32];
    bool ok = bc_noise_ready(next) && db->serial != UINT64_MAX &&
              bc_fingerprint(next->remote, proof) && equal(proof, p->fingerprint, 32);
    sodium_memzero(proof, sizeof proof);
    if (!ok) {
        pv_hit(PV_peer_mismatch);
        discard_candidate(p);
        return BC_DIRECT_DROP;
    }
    p->active ^= 1u;
    if (!send_state(db, p, utc, &event->proof)) {
        p->active ^= 1u;
        discard_candidate(p);
        return BC_DIRECT_DROP;
    }
    bc_noise_clear(pending(p));
    p->started = 0;
    p->born = db->now; p->media_caps = 0;
    p->peer_state = false;
    p->generation = ++db->serial;
    ++db->counts.completed;
    pv_hit(PV_session_open);
    return BC_DIRECT_READY;
}

static bc_direct_result_t handshake(bc_direct_t *db, const bc_mesh_t *mesh, bc_session_t *p,
                                    const bc_peer_binding_t *b, const uint8_t fp[32],
                                    const uint8_t *sk, const bc_decoded_t *d, const bc_link_t *policy,
                                    uint64_t utc, bc_direct_event_t *event)
{
    bc_noise_t *h = pending(p);
    bool m1 = d->len == BC_XX_ONE;
    if (m1) {
        if (h->phase == BC_XX_READ2 && smaller(db->fingerprint, fp)) {
            ++db->counts.crossed;
            return BC_DIRECT_KEEP_INITIATOR;
        }
        if (h->phase == BC_XX_READ3) return BC_DIRECT_DROP;
        if (p->used && !equal(b->signing, p->signing, 32)) return BC_DIRECT_DROP;
        /* An unauthenticated crossed M1 must not erase a valid initiator
         * before the ephemeral passes X25519 and M2 can be encoded. */
        bc_session_t staged = {0};
        size_t empty = 0;
        bool valid = start(db, mesh, &staged, b, fp, sk, false, policy) &&
                     bc_noise_read(pending(&staged), d->data, d->len, NULL, 0, &empty) &&
                     !empty && write_flight(db, &staged, utc, &event->response);
        if (valid) {
            bc_noise_clear(h);
            *h = *pending(&staged);
            p->started = db->now;
            p->used = true;
            memcpy(p->fingerprint, fp, 32);
            memcpy(p->signing, b->signing, 32);
        }
        sodium_memzero(&staged, sizeof staged);
        return valid ? BC_DIRECT_REPLY : BC_DIRECT_DROP;
    } else if (!((h->phase == BC_XX_READ2 && d->len == BC_XX_TWO) ||
                 (h->phase == BC_XX_READ3 && d->len == BC_XX_THREE))) {
        return BC_DIRECT_DROP;
    }
    size_t n = 0;
    if (!bc_noise_read(h, d->data, d->len, NULL, 0, &n) || n) {
        pv_hit(PV_handshake_auth);
        discard_candidate(p);
        return BC_DIRECT_DROP;
    }
    if (!bc_noise_ready(h) && !write_flight(db, p, utc, &event->response)) return BC_DIRECT_DROP;
    return promote(db, p, utc, event);
}

static bc_direct_result_t encrypted(bc_direct_t *db, bc_session_t *p,
                                    bc_mesh_t *mesh, const bc_decoded_t *d, uint64_t utc,
                                    bc_direct_event_t *event)
{
    if (!allow(&p->messages, db->now, 1000, 100) ||
        !allow(&db->messages, db->now, 1000, 500)) {
        ++db->counts.rate_limited;
        return BC_DIRECT_DROP;
    }
    size_t n = 0;
    uint8_t *plain=mesh->work.scratch.arena;
    if (!bc_noise_open(&p->bank[p->active],d->data,d->len,plain,BC_FRAME_MAX,&n))return BC_DIRECT_DROP;
    if(n && (plain[0]==0x20 || plain[0]==9)){
        bool ok=pm_accept(db,p,&d->packet,plain,n);
        sodium_memzero(plain,n);
        return ok?BC_DIRECT_MEDIA:BC_DIRECT_DROP;
    }
    if(n>sizeof event->plaintext){sodium_memzero(plain,n);return BC_DIRECT_DROP;}
    memcpy(event->plaintext,plain,n);
    sodium_memzero(plain,n);
    if (!bc_private_decode(event->plaintext, n, &event->item)) {
        pv_hit(PV_payload_decode);
        return BC_DIRECT_DROP;
    }
    switch (event->item.type) {
    case BC_PRIVATE_MESSAGE: pv_hit(PV_text_open); return BC_DIRECT_TEXT;
    case BC_PRIVATE_DELIVERED: return BC_DIRECT_DELIVERED;
    case BC_PRIVATE_READ: return BC_DIRECT_READ;
    case BC_PRIVATE_PEER_STATE:
        if (!equal(p->signing, event->item.signing_public_key.data, 32)) {
            ++db->counts.proof_mismatch;
            pv_hit(PV_proof_invalid);
            sodium_memzero(p, sizeof *p);
            return BC_DIRECT_DROP;
        }
        if (p->peer_state && p->media_caps!=event->item.capabilities) return BC_DIRECT_DROP;
        if(!p->peer_state && db->media && (!db->media->commit ||
            !db->media->commit(db->media->ctx,p->fingerprint,p->signing,event->item.capabilities)))return BC_DIRECT_DROP;
        p->media_caps=event->item.capabilities;
        if (!p->peer_state && !send_state(db, p, utc, &event->proof)) return BC_DIRECT_DROP;
        pv_hit(PV_proof_ok);
        p->peer_state = true;
        return BC_DIRECT_STATE;
    default: return BC_DIRECT_DROP;
    }
}

/* An outer route is untrusted metadata. It grants no identity or exemption
 * from local recipient, clock, full-key and AEAD checks. */
static bool addressed(const bc_direct_t *db, const bc_link_t *l, const bc_packet_t *p)
{
    uint64_t delta = l->utc_ms >= p->timestamp ? l->utc_ms - p->timestamp :
                                                p->timestamp - l->utc_ms;
    if (!p->timestamp || delta > BC_LIVE_SKEW_MS || p->rsr || !p->recipient ||
        !equal(p->recipient, db->fingerprint, 8) || equal(p->sender, db->fingerprint, 8) ||
        p->route_count > 7) return false;
    for (unsigned i = 0; i < p->route_count; ++i) {
        const uint8_t *hop = p->route + i * 8;
        static const uint8_t broadcast[8] = {255,255,255,255,255,255,255,255};
        if (equal(hop, p->sender, 8) || equal(hop, p->recipient, 8) ||
            equal(hop, broadcast, 8)) return false;
        for (unsigned j = 0; j < i; ++j) if (equal(hop, p->route + j * 8, 8)) return false;
    }
    return true;
}

static bool noise_type(uint8_t kind)
{
    return kind == BC_HANDSHAKE || kind == BC_ENCRYPTED;
}

static bc_direct_result_t process(bc_direct_t *db, bc_direct_cache_t *cache,
                                  bc_mesh_t *mesh, const bc_link_t *l,
                                  const uint8_t *raw, size_t len, const uint8_t *sk,
                                  bc_direct_event_t *event)
{
    if (!l || !l->self || !cache || cache->next >= 32 || !mesh || !l->utc_ms || !l->ingress ||
        (l->ingress & (l->ingress - 1u)) || ((l->ingress | l->central) & ~l->links) ||
        l->now_ms < mesh->now || !bc_direct_tick(db, l->now_ms) ||
        !equal(l->self, db->fingerprint, 8) || len > BC_LINK_VALUE_MAX) return BC_DIRECT_DROP;
    mesh->now = l->now_ms;
    /* Bound work before decompression or optional signature verification.
     * Admission of malformed inputs consumes the same local link allowance. */
    unsigned index = 0;
    for (uint32_t bits = l->ingress; bits > 1u; bits >>= 1) ++index;
    if (!allow(&db->ingress[index], db->now, 1000, 100) ||
        !allow(&db->global_ingress, db->now, 1000, 500)) {
        ++db->counts.rate_limited;
        return BC_DIRECT_DROP;
    }
    bc_decoded_t d;
    if (!bc_decode(&mesh->work, raw, len, &d) || !addressed(db, l, &d.packet)) {
        pv_hit(PV_direct_envelope);
        return BC_DIRECT_DROP;
    }
    const bc_peer_binding_t *b = binding(mesh, d.packet.sender);
    if (!b) return BC_DIRECT_DROP;
    bc_frag_view_t part = {0};
    if (d.packet.type == BC_FRAGMENT) {
        if (d.packet.signature || !bc_frag_parse(d.data, d.len, &part) ||
            !noise_type(part.original_type)) return BC_DIRECT_DROP;
        for (size_t i = 0; i < 32; ++i) {
            const bc_direct_stream_t *e = &cache->streams[i];
            if (e->stamp == d.packet.timestamp && db->now - e->at <= BC_FRAG_TIMEOUT_MS &&
                equal(e->sender, b->sender, 8) && equal(e->stream, part.id, 8))
                return BC_DIRECT_REPEAT;
        }
        bc_frag_meta_t meta = { .recipient = d.packet.recipient, .timestamp = d.packet.timestamp,
                                .ttl = d.packet.ttl };
        memcpy(meta.sender, b->sender, 8);
        size_t n = 0;
        bc_frag_result_t r = bc_frag_push(&mesh->fragments, &meta, d.data, d.len, db->now,
                                          mesh->inner, sizeof mesh->inner, &n);
        if (r == BC_FRAG_DUPLICATE) return BC_DIRECT_REPEAT;
        if (r == BC_FRAG_STORED) return BC_DIRECT_PART;
        if (r != BC_FRAG_COMPLETE || !bc_decode(&mesh->work, mesh->inner, n, &d) ||
            d.packet.type != part.original_type || d.packet.timestamp != meta.timestamp ||
            !addressed(db, l, &d.packet) || !equal(d.packet.sender, b->sender, 8))
            return BC_DIRECT_DROP;
    }
    if (!noise_type(d.packet.type) || (d.packet.type == BC_HANDSHAKE ?
        (d.len != BC_XX_ONE && d.len != BC_XX_TWO && d.len != BC_XX_THREE) :
        (d.len <= BC_NOISE_OVERHEAD || d.len > BC_NOISE_CIPHER_MAX)))
        return BC_DIRECT_DROP;
    if (d.packet.signature && !bc_verify(&mesh->work, &d.packet, b->signing)) {
        pv_hit(PV_signature_fail);
        return BC_DIRECT_DROP;
    }
    if (!bc_fingerprint(b->noise, event->fingerprint) ||
        !equal(event->fingerprint, b->sender, 8)) return BC_DIRECT_DROP;
    bool xx = d.packet.type == BC_HANDSHAKE;
    bc_session_t *p = select_slot(db, event->fingerprint, xx && d.len == BC_XX_ONE);
    if (!p || (p->used && !equal(b->signing, p->signing, 32))) {
        pv_hit(!p ? PV_session_missing : PV_peer_mismatch);
        return BC_DIRECT_DROP;
    }
    if (!xx && !bc_noise_ready(&p->bank[p->active])) pv_hit(PV_session_missing);
    bc_direct_result_t result = xx ?
        handshake(db, mesh, p, b, event->fingerprint, sk, &d, l, l->utc_ms, event) :
        encrypted(db, p, mesh, &d, l->utc_ms, event);
    if (result == BC_DIRECT_DROP) {
        if (xx) pv_hit(PV_handshake_drop);
        return result;
    }
    if (result != BC_DIRECT_REPLY && result != BC_DIRECT_KEEP_INITIATOR)
        event->generation = p->generation;
    if (part.original_type) {
        bc_direct_stream_t *e = &cache->streams[cache->next];
        cache->next = (cache->next + 1u) % 32;
        e->stamp = d.packet.timestamp;
        e->at = db->now;
        memcpy(e->sender, b->sender, 8);
        memcpy(e->stream, part.id, 8);
    }
    return result;
}

bc_direct_result_t bc_direct_receive(bc_direct_t *db, bc_direct_cache_t *cache,
                                     bc_mesh_t *mesh, const bc_link_t *link,
                                     const uint8_t *raw, size_t len, const uint8_t *sk,
                                     bc_direct_event_t *event)
{
    bc_direct_event_clear(event);
    if (!db || !db->initialized) return BC_DIRECT_DROP;
    ++db->counts.inputs;
    bc_direct_result_t r = event ? process(db, cache, mesh, link, raw, len, sk, event) :
                                   BC_DIRECT_DROP;
    switch (r) {
    case BC_DIRECT_DROP:
        ++db->counts.drops;
        bc_direct_event_clear(event);
        break;
    case BC_DIRECT_PART: ++db->counts.partial; break;
    case BC_DIRECT_REPEAT: ++db->counts.repeated; break;
    case BC_DIRECT_MEDIA: case BC_DIRECT_TEXT: case BC_DIRECT_DELIVERED: case BC_DIRECT_READ: case BC_DIRECT_STATE:
        ++db->counts.opened;
        break;
    default: break;
    }
    return r;
}

// SPDX-License-Identifier: AGPL-3.0-only
/* Synthetic, unfragmented worker tests. Previously admitted public bindings
 * are constructed directly. No device I/O, persistence or real identities. */
#include "bc_direct.h"
#include "bc_diag.h"
#include "bc_crypto.h"
#include "bc_primitives.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    bc_mesh_t mesh;
    bc_direct_t db;
    bc_direct_cache_t cache;
    bc_direct_event_t event;
    uint8_t test_secret[32];
} node_t;

enum { NODES = BC_SESSION_COUNT + 2u > 5u ? BC_SESSION_COUNT + 2u : 5u };
static node_t *nodes;
static unsigned long checks;
static uint64_t now;
static const uint64_t utc = UINT64_C(1800000000000);

static void clear_nodes(void)
{
    if (!nodes) return;
    sodium_memzero(nodes, NODES * sizeof *nodes);
    free(nodes);
    nodes = NULL;
}

#define CHECK(expression) do { \
    ++checks; \
    if (!(expression)) { \
        fprintf(stderr, "lifecycle failed line=%d checks=%lu\n", __LINE__, checks); \
        clear_nodes(); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static bool blank(const void *p, size_t len)
{
    const uint8_t *bytes = p;
    unsigned diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= bytes[i];
    return diff == 0;
}

static void bind_peer(node_t *me, size_t slot, const node_t *peer)
{
    bc_peer_binding_t *b = &me->mesh.bindings[slot];
    b->occupied = true;
    memcpy(b->sender, peer->db.fingerprint, sizeof b->sender);
    memcpy(b->noise, peer->db.local, sizeof b->noise);
    memcpy(b->signing, peer->db.signing, sizeof b->signing);
    b->observed_ms = now;
    b->latest_announce = utc;
}

static void reset(size_t count)
{
    CHECK(count > 1 && count <= NODES && count <= BC_PEERS);
    sodium_memzero(nodes, NODES * sizeof *nodes);
    now = 100;
    for (size_t i = 0; i < count; ++i) {
        node_t *n = nodes + i;
        uint8_t sk[64], signing[32], pk[32];
        bool ok = crypto_sign_keypair(signing, sk) == 0;
        sodium_memzero(sk, sizeof sk);
        ok = ok && bc_random32(n->test_secret) && bc_x_public(n->test_secret, pk) &&
             bc_direct_init(&n->db, pk, signing);
        sodium_memzero(signing, sizeof signing);
        sodium_memzero(pk, sizeof pk);
        CHECK(ok);
    }
    for (size_t i = 0; i < count; ++i) {
        for (size_t j = 0; j < count; ++j) {
            if (i != j) bind_peer(nodes + i, j, nodes + j);
        }
    }
}

static bool begin(const node_t *identity, node_t *a, const uint8_t fp[32],
                  uint64_t stamp, bc_direct_frame_t *first)
{
    uint8_t transient[32];
    memcpy(transient, identity->test_secret, sizeof transient);
    bool ok = bc_direct_begin(&a->db, &a->mesh, fp, transient, now, stamp, first);
    sodium_memzero(transient, sizeof transient);
    return ok;
}

static bc_direct_result_t receive_at(node_t *n, const bc_direct_frame_t *f,
                                     uint64_t clock, const node_t *identity)
{
    bc_link_t l = {.now_ms = now, .utc_ms = clock, .links = 1, .ingress = 1,
                   .self = n->db.fingerprint};
    uint8_t transient[32] = {0};
    if (identity) memcpy(transient, identity->test_secret, sizeof transient);
    CHECK(f->len && f->len <= BC_LINK_VALUE_MAX);
    bc_direct_result_t r = bc_direct_receive(&n->db, &n->cache, &n->mesh, &l,
                                              f->bytes, f->len,
                                              identity ? transient : NULL, &n->event);
    sodium_memzero(transient, sizeof transient);
    if (r == BC_DIRECT_DROP) CHECK(blank(&n->event, sizeof n->event));
    return r;
}

static bc_direct_result_t receive(node_t *n, const bc_direct_frame_t *f)
{
    return receive_at(n, f, utc, NULL);
}

static bool send_text(node_t *a, const node_t *b, uint64_t generation, bc_direct_frame_t *out)
{
    const uint8_t id = 'i', text = 't';
    const bc_private_t item = { .type = BC_PRIVATE_MESSAGE,
                                .message_id = {&id, 1}, .text = {&text, 1} };
    return bc_direct_send(&a->db, b->db.fingerprint, generation, &item, now, utc, out);
}

static void deliver(node_t *a, uint64_t ga, node_t *b, uint64_t gb)
{
    bc_direct_frame_t out;
    CHECK(send_text(a, b, ga, &out));
    CHECK(receive(b, &out) == BC_DIRECT_TEXT);
    CHECK(b->event.generation == gb && b->event.item.text.len == 1 &&
          b->event.item.text.data[0] == 't');
    bc_direct_event_clear(&b->event);
    CHECK(blank(&b->event, sizeof b->event));
}

static bool matches(const node_t *a, const node_t *b, uint64_t generation)
{
    return bc_direct_matches(&a->db, b->db.fingerprint, generation, b->db.fingerprint);
}

/* Complete an exchange after delivery of M1. Check both proofs and ensure a
 * second authenticated state is consumed without endless echoes. */
static void finish(node_t *a, node_t *b)
{
    CHECK(receive(a, &b->event.response) == BC_DIRECT_READY);
    CHECK(a->event.generation && a->event.proof.len && a->event.response.len);
    CHECK(receive(b, &a->event.response) == BC_DIRECT_READY);
    CHECK(b->event.generation && b->event.proof.len && !b->event.response.len);
    bc_direct_frame_t proof_b = b->event.proof;
    CHECK(receive(b, &a->event.proof) == BC_DIRECT_STATE);
    CHECK(receive(a, &proof_b) == BC_DIRECT_STATE);
    CHECK(a->event.proof.len && b->event.proof.len);
    proof_b = b->event.proof;
    CHECK(receive(b, &a->event.proof) == BC_DIRECT_STATE);
    CHECK(receive(a, &proof_b) == BC_DIRECT_STATE);
    CHECK(!a->event.proof.len && !b->event.proof.len);
    CHECK(matches(a, b, a->event.generation) && matches(b, a, b->event.generation));
}

static void connect_pair(node_t *a, node_t *b)
{
    bc_direct_frame_t first;
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    CHECK(receive_at(b, &first, utc, b) == BC_DIRECT_REPLY);
    finish(a, b);
}

static void clock_and_identity(node_t *a, node_t *b)
{
    reset(2);
    bc_direct_frame_t first, rejected;
    uint8_t bad[32] = {0};
    CHECK(!bc_fingerprint(bad, first.bytes) && blank(first.bytes, 32));
    memcpy(bad, b->db.fingerprint, 32);
    bad[31] ^= 1; /* A matching short routing ID cannot stand in for the full pin. */
    CHECK(!begin(a, a, bad, utc, &first));
    CHECK(!begin(a, a, a->db.fingerprint, utc, &first));
    CHECK(!begin(a, a, b->db.fingerprint, 0, &first));
    CHECK(!begin(b, a, b->db.fingerprint, utc, &first));
    CHECK(blank(&first, sizeof first));
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    CHECK(!begin(a, a, b->db.fingerprint, utc, &rejected));
    CHECK(blank(&rejected, sizeof rejected));
    CHECK(receive_at(b, &first, 0, b) == BC_DIRECT_DROP);
    CHECK(receive_at(b, &first, utc - BC_LIVE_SKEW_MS - 1, b) == BC_DIRECT_DROP);
    CHECK(receive_at(b, &first, utc + BC_LIVE_SKEW_MS + 1, b) == BC_DIRECT_DROP);
    CHECK(receive_at(b, &first, UINT64_MAX, b) == BC_DIRECT_DROP);
    CHECK(receive_at(b, &first, utc, NULL) == BC_DIRECT_DROP);
    CHECK(receive_at(b, &first, utc, a) == BC_DIRECT_DROP);
    CHECK(blank(b->db.slots, sizeof b->db.slots));
    CHECK(receive_at(b, &first, utc + BC_LIVE_SKEW_MS, b) == BC_DIRECT_REPLY);
    CHECK(receive_at(b, &first, utc, b) == BC_DIRECT_DROP);
    /* A rejected receive clears the event. Recreate both boundary cases. */
    reset(2);
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    CHECK(receive_at(b, &first, utc - BC_LIVE_SKEW_MS, b) == BC_DIRECT_REPLY);
    finish(a, b);
    const uint64_t ga = a->event.generation, gb = b->event.generation;
    CHECK(!bc_direct_matches(&a->db, b->db.fingerprint, ga, bad));
    CHECK(!bc_direct_matches(&a->db, b->db.fingerprint, 0, b->db.fingerprint));
    CHECK(!bc_direct_matches(&a->db, b->db.fingerprint, ga, NULL));
    CHECK(send_text(a, b, ga, &first));
    --now;
    CHECK(!bc_direct_tick(&a->db, now));
    CHECK(!send_text(a, b, ga, &rejected) && blank(&rejected, sizeof rejected));
    CHECK(receive(b, &first) == BC_DIRECT_DROP);
    ++now;
    CHECK(receive(b, &first) == BC_DIRECT_TEXT && b->event.generation == gb);
    CHECK(receive(b, &first) == BC_DIRECT_DROP);
    CHECK(receive_at(b, &first, utc, NULL) == BC_DIRECT_DROP);
    sodium_memzero(bad, sizeof bad);
}

/* Both candidate peers have valid keys. Readdress complete unsigned packets
 * between synthetic endpoints. The encrypted static must still match the pin. */
static void pin_continuity(node_t *a, node_t *b, node_t *c)
{
    reset(3);
    connect_pair(a, b);
    const uint64_t ga = a->event.generation, gb = b->event.generation;
    bc_direct_frame_t first;
    ++now;
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    CHECK(first.bytes[0] == 1 && first.bytes[11] == 1);
    memcpy(first.bytes + 22, c->db.fingerprint, 8);
    CHECK(receive_at(c, &first, utc, c) == BC_DIRECT_REPLY);
    memcpy(c->event.response.bytes + 14, b->db.fingerprint, 8);
    CHECK(receive(a, &c->event.response) == BC_DIRECT_DROP);
    CHECK(matches(a, b, ga) && matches(b, a, gb));
    deliver(a, ga, b, gb);
    bc_direct_forget(&c->db, a->db.fingerprint);
    ++now;
    CHECK(begin(c, c, b->db.fingerprint, utc, &first));
    memcpy(first.bytes + 14, a->db.fingerprint, 8);
    CHECK(receive_at(b, &first, utc, b) == BC_DIRECT_REPLY);
    memcpy(b->event.response.bytes + 22, c->db.fingerprint, 8);
    CHECK(receive(c, &b->event.response) == BC_DIRECT_READY);
    memcpy(c->event.response.bytes + 14, a->db.fingerprint, 8);
    CHECK(receive(b, &c->event.response) == BC_DIRECT_DROP);
    CHECK(matches(b, a, gb));
    deliver(b, gb, a, ga);
}

static void proof_mismatch(node_t *a, node_t *b)
{
    reset(2);
    /* A's cached signing key disagrees with B's authenticated peer state. */
    a->mesh.bindings[1].signing[31] ^= 1;
    bc_direct_frame_t first;
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    CHECK(receive_at(b, &first, utc, b) == BC_DIRECT_REPLY);
    CHECK(receive(a, &b->event.response) == BC_DIRECT_READY);
    uint64_t ga = a->event.generation;
    CHECK(receive(b, &a->event.response) == BC_DIRECT_READY);
    CHECK(receive(a, &b->event.proof) == BC_DIRECT_DROP);
    CHECK(a->db.counts.proof_mismatch == 1 && blank(a->db.slots, sizeof a->db.slots));
    CHECK(pv_metrics[PV_proof_invalid] == 1);
    CHECK(!matches(a, b, ga) && !send_text(a, b, ga, &first));
    CHECK(blank(&first, sizeof first));
}

static void recovery(node_t *a, node_t *b)
{
    reset(2);
    connect_pair(a, b);
    const uint64_t ga = a->event.generation, gb = b->event.generation;
    CHECK(!bc_direct_renew_due(&a->db, b->db.fingerprint, now + BC_RENEW_MS - 1));
    CHECK(bc_direct_renew_due(&a->db, b->db.fingerprint, now + BC_RENEW_MS));
    bc_direct_frame_t first, saved;
    CHECK(send_text(a, b, ga, &saved));
    ++now;
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    CHECK(receive_at(b, &first, utc, b) == BC_DIRECT_REPLY);
    deliver(b, gb, a, ga);
    /* A replacement M2 with an invalid tag must not remove the old session. */
    b->event.response.bytes[30 + BC_XX_TWO - 1] ^= 1;
    unsigned failed = pv_metrics[PV_handshake_auth];
    CHECK(receive(a, &b->event.response) == BC_DIRECT_DROP);
    CHECK(pv_metrics[PV_handshake_auth] == failed+1);
    CHECK(matches(a, b, ga) && matches(b, a, gb));
    deliver(a, ga, b, gb);
    now += BC_XX_WAIT3_MS;
    CHECK(bc_direct_tick(&b->db, now) && b->db.counts.timed_out == 1);
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    CHECK(receive_at(b, &first, utc, b) == BC_DIRECT_REPLY);
    now += BC_XX_WAIT2_MS - 1;
    CHECK(bc_direct_tick(&a->db, now) && !a->db.counts.timed_out);
    ++now;
    CHECK(bc_direct_tick(&a->db, now) && a->db.counts.timed_out == 1);
    CHECK(receive(a, &b->event.response) == BC_DIRECT_DROP);
    now += BC_XX_WAIT3_MS - BC_XX_WAIT2_MS - 1;
    CHECK(bc_direct_tick(&b->db, now) && b->db.counts.timed_out == 1);
    ++now;
    CHECK(bc_direct_tick(&b->db, now) && b->db.counts.timed_out == 2);
    deliver(b, gb, a, ga);
    deliver(a, ga, b, gb);
    connect_pair(a, b);
    const uint64_t ga2 = a->event.generation, gb2 = b->event.generation;
    CHECK(ga2 > ga && gb2 > gb && !matches(a, b, ga) && !matches(b, a, gb));
    CHECK(!send_text(a, b, ga, &first) && blank(&first, sizeof first));
    CHECK(receive(b, &saved) == BC_DIRECT_DROP);
    deliver(a, ga2, b, gb2);
    deliver(b, gb2, a, ga2);
    CHECK(a->db.counts.completed == 2 && b->db.counts.completed == 2);
}

static void crossing(node_t *a, node_t *b)
{
    reset(2);
    /* Public routing IDs are the unsigned big-endian tie break. */
    if (memcmp(a->db.fingerprint, b->db.fingerprint, 8) > 0) {
        node_t *tmp = a;
        a = b;
        b = tmp;
    }
    bc_direct_frame_t fa, fb;
    CHECK(begin(a, a, b->db.fingerprint, utc, &fa));
    CHECK(begin(b, b, a->db.fingerprint, utc, &fb));
    CHECK(receive_at(a, &fb, utc, a) == BC_DIRECT_KEEP_INITIATOR);
    CHECK(a->db.counts.crossed == 1 && !a->event.response.len && !a->event.generation);
    CHECK(receive_at(b, &fa, utc, b) == BC_DIRECT_REPLY);
    finish(a, b);
    CHECK(a->db.counts.completed == 1 && b->db.counts.completed == 1);
    deliver(a, a->event.generation, b, b->event.generation);
}

static void malformed_crossing(node_t *a, node_t *b)
{
    reset(2);
    /* Here the larger ID is the initiator. It would yield on a valid M1. */
    if (memcmp(a->db.fingerprint, b->db.fingerprint, 8) < 0) {
        node_t *tmp = a;
        a = b;
        b = tmp;
    }
    bc_direct_frame_t first;
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    CHECK(first.len == 256 && first.bytes[0] == 1 && first.bytes[11] == 1);
    bc_direct_frame_t forged = first;
    memcpy(forged.bytes + 14, b->db.fingerprint, 8);
    memcpy(forged.bytes + 22, a->db.fingerprint, 8);
    memset(forged.bytes + 30, 0, BC_XX_ONE);
    /* Exercise failure both before DH (zero) and during DH (low order). */
    for (unsigned i = 0; i < 2; ++i) {
        forged.bytes[30] = (uint8_t)i;
        ++now;
        CHECK(receive_at(a, &forged, utc, a) == BC_DIRECT_DROP);
        const bc_session_t *pending = a->db.slots;
        CHECK(pending->used && pending->started == 100);
        CHECK(pending->bank[1u - pending->active].phase == BC_XX_READ2);
    }
    CHECK(receive_at(b, &first, utc, b) == BC_DIRECT_REPLY);
    finish(a, b);
    deliver(a, a->event.generation, b, b->event.generation);
}

static void generation_limit(node_t *a, node_t *b)
{
    reset(2);
    a->db.serial = UINT64_MAX - 1;
    connect_pair(a, b);
    const uint64_t ga = a->event.generation, gb = b->event.generation;
    CHECK(ga == UINT64_MAX);
    bc_direct_frame_t first;
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    CHECK(receive_at(b, &first, utc, b) == BC_DIRECT_REPLY);
    CHECK(receive(a, &b->event.response) == BC_DIRECT_DROP);
    CHECK(matches(a, b, ga) && a->db.serial == UINT64_MAX);
    deliver(a, ga, b, gb);
}

static void admission_limits(node_t *a, node_t *b)
{
    bc_direct_frame_t first;
    reset(5);
    for (size_t i = 1; i <= 3; ++i) {
        const uint8_t *fp = nodes[i].db.fingerprint;
        for (unsigned j = 0; j < 10; ++j) {
            CHECK(begin(a, a, fp, utc, &first));
            bc_direct_forget(&a->db, fp);
        }
        CHECK(!begin(a, a, fp, utc, &first));
    }
    CHECK(!begin(a, a, nodes[4].db.fingerprint, utc, &first));
    CHECK(a->db.counts.rate_limited == 4);
    now += 59999;
    CHECK(!begin(a, a, b->db.fingerprint, utc, &first));
    ++now;
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    reset(BC_SESSION_COUNT + 2);
    for (size_t i = 1; i <= BC_SESSION_COUNT; ++i)
        CHECK(begin(a, a, nodes[i].db.fingerprint, utc, &first));
    CHECK(!begin(a, a, nodes[BC_SESSION_COUNT + 1].db.fingerprint, utc, &first));
    CHECK(a->db.counts.full == 1);
    now += BC_XX_WAIT2_MS;
    CHECK(bc_direct_tick(&a->db, now) && a->db.counts.timed_out == BC_SESSION_COUNT);
    CHECK(blank(a->db.slots, sizeof a->db.slots));
    CHECK(begin(a, a, nodes[BC_SESSION_COUNT + 1].db.fingerprint, utc, &first));
}

static void ingress_limits(node_t *a, node_t *b)
{
    reset(2);
    bc_direct_frame_t first;
    CHECK(begin(a, a, b->db.fingerprint, utc, &first));
    bc_link_t l = {.now_ms = now, .utc_ms = utc, .links = UINT32_MAX,
                   .self = b->db.fingerprint};
    for (unsigned i = 0; i < 500; ++i) {
        /* Invalid traffic still has to consume the pre-parse budget. */
        l.ingress = UINT32_C(1) << (i / 100);
        bc_direct_result_t r = bc_direct_receive(&b->db, &b->cache, &b->mesh,
                &l, first.bytes, 1, NULL, &b->event);
        CHECK(r == BC_DIRECT_DROP && !b->db.counts.rate_limited);
    }
    l.ingress = UINT32_C(1) << 31;
    CHECK(bc_direct_receive(&b->db, &b->cache, &b->mesh, &l, first.bytes, 1,
                            NULL, &b->event) == BC_DIRECT_DROP);
    CHECK(b->db.counts.rate_limited == 1 && blank(&b->event, sizeof b->event));
    now += 1000;
    CHECK(receive_at(b, &first, utc, b) == BC_DIRECT_REPLY);
    finish(a, b);
}

static void message_limits(node_t *a, node_t *b)
{
    reset(2);
    connect_pair(a, b);
    const uint64_t ga = a->event.generation;
    bc_direct_frame_t wire;
    now += 1000;
    for (unsigned i = 0; i < 100; ++i) {
        CHECK(send_text(a, b, ga, &wire));
        CHECK(receive(b, &wire) == BC_DIRECT_TEXT);
    }
    CHECK(send_text(a, b, ga, &wire));
    now += 999;
    CHECK(receive(b, &wire) == BC_DIRECT_DROP && b->db.counts.rate_limited == 1);
    ++now;
    CHECK(receive(b, &wire) == BC_DIRECT_TEXT);
    /* The two sent peer proofs also consumed transport counters. */
    CHECK(a->db.counts.sent == 103);
    for (unsigned i = 103; i < BC_RENEW_SENDS - 1; ++i) {
        if (!send_text(a, b, ga, &wire)) CHECK(false);
    }
    CHECK(!bc_direct_renew_due(&a->db, b->db.fingerprint, now));
    CHECK(send_text(a, b, ga, &wire));
    CHECK(bc_direct_renew_due(&a->db, b->db.fingerprint, now));
    CHECK(receive(b, &wire) == BC_DIRECT_TEXT);
}

static void expiry_and_forget(node_t *a, node_t *b)
{
    reset(2);
    connect_pair(a, b);
    const uint64_t ga = a->event.generation, gb = b->event.generation;
    bc_direct_frame_t wire;
    now += BC_SESSION_AGE_MS - 1;
    CHECK(send_text(a, b, ga, &wire) && matches(a, b, ga));
    ++now;
    CHECK(receive(b, &wire) == BC_DIRECT_DROP);
    CHECK(!send_text(a, b, ga, &wire) && !matches(a, b, ga) && !matches(b, a, gb));
    CHECK(a->db.counts.expired == 1 && b->db.counts.expired == 1);
    CHECK(blank(a->db.slots, sizeof a->db.slots) && blank(b->db.slots, sizeof b->db.slots));
    connect_pair(a, b);
    uint64_t newer = a->event.generation;
    CHECK(newer > ga);
    CHECK(begin(a, a, b->db.fingerprint, utc, &wire));
    bc_direct_forget(&a->db, b->db.fingerprint);
    CHECK(!matches(a, b, newer) && blank(a->db.slots, sizeof a->db.slots));
    CHECK(!send_text(a, b, newer, &wire) && blank(&wire, sizeof wire));
    memset(&a->cache, 1, sizeof a->cache);
    bc_direct_clear(&a->db, &a->cache);
    bc_direct_event_clear(&a->event);
    CHECK(blank(&a->db, sizeof a->db) && blank(&a->cache, sizeof a->cache));
    CHECK(blank(&a->event, sizeof a->event));
    CHECK(!bc_direct_tick(&a->db, now));
}

/* Independent v2.2.0 canonical inner TLVs. Distinct test IDs, both
 * directions and all three texts in one pair of authenticated generations. */
static void private_sequence(node_t *a, node_t *b)
{
    reset(2);
    bc_diag_reset();
    connect_pair(a, b);
    const uint64_t ga = a->event.generation, gb = b->event.generation;
    static const uint8_t bytes[][8] = {
        {65,65,65,65}, {71,114,195,188,195,159,101}, {71,114,117,204,136,195,159,101}
    };
    static const size_t sizes[] = {4,7,8};
    for (unsigned i=0; i<6; ++i) {
        node_t *from = i%2 ? b : a, *to = i%2 ? a : b;
        uint64_t from_gen = i%2 ? gb : ga, to_gen = i%2 ? ga : gb;
        CHECK(matches(from,to,from_gen) && matches(to,from,to_gen));
        CHECK(bc_direct_has_signing_proof(&from->db,to->db.fingerprint,from_gen));
        CHECK(bc_direct_has_signing_proof(&to->db,from->db.fingerprint,to_gen));
        uint8_t id = (uint8_t)('a'+i), raw[14] = {1,0,1,id,1,(uint8_t)sizes[i/2]};
        memcpy(raw+6, bytes[i/2], sizes[i/2]);
        bc_private_t item;
        uint8_t encoded[14];
        size_t n = 0;
        CHECK(bc_private_decode(raw,6+sizes[i/2],&item));
        CHECK(bc_private_encode(&item,encoded,sizeof encoded,&n));
        CHECK(n == 6+sizes[i/2] && !memcmp(encoded,raw,n));
        bc_direct_frame_t wire, ack;
        CHECK(bc_direct_send(&from->db,to->db.fingerprint,from_gen,&item,now,utc,&wire));
        if (!i) {
            bc_direct_frame_t tampered = wire;
            tampered.bytes[34] ^= 1;
            CHECK(receive(to,&tampered) == BC_DIRECT_DROP);
            CHECK(pv_metrics[PV_noise_auth] == 1 && !pv_metrics[PV_replay]);
        }
        CHECK(receive(to,&wire) == BC_DIRECT_TEXT && to->event.generation == to_gen);
        CHECK(to->event.item.text.len == sizes[i/2] &&
              !memcmp(to->event.item.text.data,bytes[i/2],sizes[i/2]));
        bc_private_t reply = {.type=BC_PRIVATE_DELIVERED,.message_id=to->event.item.message_id};
        CHECK(bc_direct_send(&to->db,from->db.fingerprint,to_gen,&reply,now,utc,&ack));
        CHECK(receive(from,&ack) == BC_DIRECT_DELIVERED && from->event.generation == from_gen);
        CHECK(from->event.item.message_id.len == 1 && *from->event.item.message_id.data == id);
        CHECK(receive(to,&wire) == BC_DIRECT_DROP && pv_metrics[PV_replay] == i+1);
    }
    CHECK(pv_metrics[PV_session_open] == 2 && pv_metrics[PV_text_open] == 6);
    /* Authenticated ciphertext with truncated content TLV. */
    bc_session_t *slot = &a->db.slots[0];
    const uint8_t malformed[] = {1,0,1,65,1,2,65};
    uint8_t encrypted[64];
    size_t n;
    CHECK(bc_noise_seal(&slot->bank[slot->active],malformed,sizeof malformed,encrypted,sizeof encrypted,&n));
    bc_packet_t p = {.version=1,.type=BC_ENCRYPTED,.ttl=7,.timestamp=utc,
        .sender=a->db.fingerprint,.recipient=b->db.fingerprint,.wire_payload=encrypted,.wire_len=n};
    bc_direct_frame_t frame;
    CHECK(bc_encode(&p,true,frame.bytes,sizeof frame.bytes,&frame.len));
    CHECK(receive(b,&frame) == BC_DIRECT_DROP && pv_metrics[PV_payload_decode] == 1);
    CHECK(pv_metrics[PV_noise_auth] == 1 && pv_metrics[PV_replay] == 6);
    deliver(a,ga,b,gb);
}

int main(void)
{
    CHECK(sodium_init() >= 0);
    nodes = calloc(NODES, sizeof *nodes);
    CHECK(nodes);
    node_t *a = nodes, *b = nodes + 1;
    private_sequence(a,b);
    clock_and_identity(a, b);
    pin_continuity(a, b, nodes + 2);
    proof_mismatch(a, b);
    recovery(a, b);
    crossing(a, b);
    malformed_crossing(a, b);
    generation_limit(a, b);
    admission_limits(a, b);
    ingress_limits(a, b);
    message_limits(a, b);
    expiry_and_forget(a, b);
    clear_nodes();
    printf("lifecycle passed cases=12 checks=%lu session_slots=%u\n", checks,
           (unsigned)BC_SESSION_COUNT);
    return EXIT_SUCCESS;
}

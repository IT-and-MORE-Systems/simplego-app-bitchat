// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_mesh.h"
#include "bc_diag.h"
#include "bc_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr, "mesh failed at line %d\n", __LINE__); exit(1); } } while (0)

static const uint8_t all[8] = {255,255,255,255,255,255,255,255};
static const uint8_t local[8] = {1};
static uint8_t sender[8], noise[32] = {3}, pk[32], sk[64], alt_pk[32], alt_sk[64];
static uint8_t frame[BC_FRAME_MAX], other[BC_FRAME_MAX], payload[BC_FRAME_MAX];
static uint8_t attr[BC_LINK_VALUE_MAX], out[BC_LINK_VALUE_MAX];
static bc_wire_work_t *tx;
static bc_mesh_t *s;
static bc_link_t l;
static bc_rx_t v;
static size_t n;
static uint32_t mask;
static const uint64_t utc = UINT64_C(1800000000000);

static size_t sign_frame(uint8_t *raw, uint8_t type, const uint8_t *to, uint64_t at,
                         size_t len, bool compress, bool alternative)
{
    bc_packet_t p = {.version = 1, .sender = sender, .type = type, .recipient = to,
                     .ttl = 7, .timestamp = at};
    uint8_t sig[64];
    CHECK(bc_prepare(tx, &p, payload, len, compress));
    CHECK(bc_sign(tx, &p, alternative ? alt_sk : sk, sig));
    p.signature = sig;
    size_t written;
    CHECK(bc_encode(&p, false, raw, sizeof frame, &written));
    return written;
}

static size_t announce(bool alternate, uint64_t at)
{
    const uint8_t name[2] = {'x', 'y'};
    bc_announce_t a = { .nickname = {name, sizeof name}, .noise_public_key = {noise, 32},
                        .signing_public_key = {alternate ? alt_pk : pk, 32}};
    size_t written;
    CHECK(bc_announce_encode(&a, payload, sizeof payload, &written));
    return sign_frame(frame, BC_ANNOUNCE, NULL, at, written, false, alternate);
}

static void reset(void)
{
    bc_mesh_clear(s);
    l = (bc_link_t){ .now_ms = 100, .utc_ms = utc, .self = local, .relay = true,
                    .ingress = 1, .links = 7, .central = 2 };
}

static bool poll_after(uint64_t delta)
{
    l.now_ms += delta;
    return bc_mesh_poll(s, l.now_ms, l.links, out, sizeof out, &n, &mask);
}

static void discover(void)
{
    size_t len = announce(false, utc);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_DISCOVERED);
    CHECK(v.announce.nickname.len == 2 && v.decoded.packet.signature);
    CHECK(s->counts.announcements == 1 && s->counts.scheduled == 1);
    CHECK(bc_mesh_reachable(s->bindings, l.now_ms + BC_REACHABLE_MS));
    CHECK(!bc_mesh_reachable(s->bindings, l.now_ms + BC_REACHABLE_MS + 1));
    CHECK(!poll_after(0));
    CHECK(poll_after(220) && n == len && mask == 6);
    CHECK(out[2] == 6 && !memcmp(frame + 3, out + 3, n - 3));
    CHECK(!poll_after(0));
}

static void android_signature_checks(void)
{
    reset();
    bc_diag_reset();
    size_t len = announce(false,utc+123);
    bc_stamp_record(false,frame);
    CHECK(bc_stamp_read(false) == utc+123);
    /* Change a nickname byte without touching its length or the key TLVs. */
    frame[24] ^= 1;
    CHECK(bc_mesh_ingest(s,&l,frame,len,&v) == BC_REJECTED);
    CHECK(!s->bindings[0].occupied && bc_metrics[D_rx_auth_signature]==1);
    frame[24] ^= 1;
    CHECK(bc_mesh_ingest(s,&l,frame,len,&v) == BC_DISCOVERED);
    memset(payload,'A',4);
    len = sign_frame(frame,BC_PUBLIC,NULL,utc+124,4,false,false);
    bc_stamp_record(true,frame);
    CHECK(bc_stamp_read(true)==utc+124);
    frame[len-1] ^= 1;
    CHECK(bc_mesh_ingest(s,&l,frame,len,&v)==BC_REJECTED);
    CHECK(bc_metrics[D_rx_auth_signature]==2);
    frame[len-1] ^= 1;
    CHECK(bc_mesh_ingest(s,&l,frame,len,&v)==BC_RECEIVED);
    len=announce(true,utc+125);
    CHECK(bc_mesh_ingest(s,&l,frame,len,&v)==BC_REJECTED);
    CHECK(bc_metrics[D_rx_auth_key]==1);
    len=announce(false,utc/1000);
    CHECK(bc_mesh_ingest(s,&l,frame,len,&v)==BC_REJECTED);
    CHECK(bc_metrics[D_rx_time_skew]>0);
}

static void identity(void)
{
    reset();
    memset(payload, 'A', 1);
    size_t len = sign_frame(frame, BC_PUBLIC, NULL, utc, 1, false, false);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    sender[0] ^= 1;
    len = announce(false, utc);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    sender[0] ^= 1;
    len = announce(false, utc);
    l.self = sender;
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    l.self = local;
    l.utc_ms = 0;
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    l.utc_ms = utc;
    frame[len - 1] ^= 1;
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    CHECK(!s->counts.scheduled && !s->used && s->counts.dropped == 5);
    discover();
    len = announce(true, utc + 1);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED && !v.announce.nickname.data);
    len = announce(false, utc - 1);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    memset(payload, 'B', 240);
    len = sign_frame(frame, BC_PUBLIC, all, utc, 240, true, true);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    len = sign_frame(frame, BC_PUBLIC, local, utc, 240, true, false);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    len = sign_frame(frame, BC_PUBLIC, all, utc, 240, true, false);
    frame[len - 1] ^= 1;
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    frame[len - 1] ^= 1;
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_RECEIVED);
    CHECK(v.text.len == 240 && !memcmp(v.text.data, payload, 240) && v.decoded.packet.compressed);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_DUPLICATE && !v.text.data);
    l.ingress = 2;
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_DUPLICATE && s->counts.cancelled == 1);
    CHECK(!poll_after(250));
    len = sign_frame(frame, BC_PUBLIC, NULL, utc, 240, false, false);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_DUPLICATE);
    CHECK(s->counts.messages == 1 && s->counts.duplicate == 3);
    len = sign_frame(frame, BC_PUBLIC, NULL, utc + 3, 240, false, false);
    frame[11] |= 0x10;
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    frame[11] &= 0xef;
    frame[2] = 1;
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_RECEIVED);
    CHECK(!poll_after(300));
    frame[2] = 7;
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_DUPLICATE);
    CHECK(!poll_after(300));
    payload[0] = 0xff;
    len = sign_frame(frame, BC_PUBLIC, NULL, utc + 4, 240, false, false);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    CHECK(!bc_mesh_poll(s, l.now_ms - 1, l.links, out, sizeof out, &n, &mask));
}

static void clock_checks(void)
{
    reset();
    discover();
    const uint64_t stamps[] = {utc - BC_LIVE_SKEW_MS, utc + BC_LIVE_SKEW_MS,
                               utc - BC_LIVE_SKEW_MS - 1, utc + BC_LIVE_SKEW_MS + 1,
                               UINT64_MAX, 0};
    payload[0] = 'Z';
    for (size_t i = 0; i < sizeof stamps / sizeof stamps[0]; ++i) {
        size_t len = sign_frame(frame, BC_PUBLIC, NULL, stamps[i], 1, false, false);
        CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == (i < 2 ? BC_RECEIVED : BC_REJECTED));
    }
    CHECK(s->counts.messages == 2 && s->counts.dropped == 4);
}

static void fragment_path(void)
{
    reset();
    discover();
    uint8_t id[8] = {9};
    memset(payload, 'c', 1943);
    size_t len = sign_frame(frame, BC_PUBLIC, all, utc + 1, 1943, false, false);
    bc_train_t train;
    CHECK(!bc_split_init(tx, frame, len, id, 43, &train));
    CHECK(!bc_split_init(tx, frame, len, id, 44, &train));
    CHECK(!bc_split_init(tx, frame, len, id, 513, &train));
    CHECK(bc_split_init(tx, frame, len, id, 128, &train));
    CHECK(train.chunk == 85 && train.count == 24);
    CHECK(!bc_split_part(tx, &train, train.count, attr, sizeof attr, &n));
    for (size_t i = train.count; i-- > 0;) {
        CHECK(bc_split_part(tx, &train, i, attr, sizeof attr, &n));
        CHECK(n <= 128);
        bc_rx_status_t status = bc_mesh_ingest(s, &l, attr, n, &v);
        CHECK(status == (i ? BC_INCOMPLETE : BC_RECEIVED));
        if (i == 1) CHECK(bc_mesh_ingest(s, &l, attr, n, &v) == BC_DUPLICATE);
    }
    CHECK(v.reassembled && v.decoded.packet.ttl == 0 && v.text.len == 1943);
    CHECK(!memcmp(payload, v.text.data, v.text.len));
    CHECK(s->counts.scheduled == 1 && !poll_after(300));
    /* Reassembled compressed logical text must survive verification scratch reuse. */
    len = sign_frame(other, BC_PUBLIC, NULL, utc + 2, 1943, true, false);
    id[1]++;
    CHECK(bc_split_init(tx, other, len, id, 65, &train) && train.count == 4);
    l.allow_fragment_relay = true;
    for (size_t i = 0; i < train.count; ++i) {
        CHECK(bc_split_part(tx, &train, i, attr, sizeof attr, &n));
        CHECK(bc_mesh_ingest(s, &l, attr, n, &v) ==
              (i + 1 == train.count ? BC_RECEIVED : BC_INCOMPLETE));
    }
    CHECK(v.reassembled && v.text.len == 1943 && !memcmp(v.text.data, payload, 1943));
    CHECK(s->counts.scheduled == 1 + train.count);
    for (size_t i = 0; i < train.count; ++i) {
        CHECK(poll_after(30));
        CHECK(out[1] == BC_FRAGMENT && out[2] == 6 && mask == 6 && n <= 65);
    }
    CHECK(!poll_after(0));
    /* Invalid inner signature, sender, type, time, RSR and directed recipient. */
    l.allow_fragment_relay = true;
    for (unsigned fault = 0; fault < 6; ++fault) {
        ++id[2];
        len = sign_frame(frame, BC_PUBLIC, fault == 5 ? local : NULL,
                         utc + 10 + fault, 220, false, false);
        if (fault == 0) frame[len - 1] ^= 1;
        CHECK(bc_split_init(tx, frame, len, id, 120, &train));
        for (size_t i = 0; i < train.count; ++i) {
            CHECK(bc_split_part(tx, &train, i, attr, sizeof attr, &n));
            if (fault == 1) attr[14] ^= 1;
            if (fault == 2) attr[22 + 12] = BC_ANNOUNCE;
            if (fault == 3) attr[10] ^= 1;
            if (fault == 4 && !i) attr[22 + 13 + 11] |= 0x10;
            if (fault == 5) memset(attr + 22, 0xff, 8);
            CHECK(bc_mesh_ingest(s, &l, attr, n, &v) ==
                  (i + 1 == train.count ? BC_REJECTED : BC_INCOMPLETE));
            CHECK(!v.text.data && !v.decoded.data);
        }
        CHECK(!poll_after(300));
    }
    CHECK(s->counts.cancelled >= 6);
    l.allow_fragment_relay = false;
    CHECK(s->counts.messages == 2 && s->counts.dropped == 6);
    CHECK(bc_split_part(tx, &train, 0, attr, sizeof attr, &n));
    memset(attr + 22, 0xff, 8);
    CHECK(bc_mesh_ingest(s, &l, attr, n, &v) == BC_INCOMPLETE);
    CHECK(!poll_after(BC_FRAG_TIMEOUT_MS + 1) && s->fragments.expired == 1);
}

static void capacity(void)
{
    reset();
    l.relay = false;
    for (unsigned i = 0; i <= BC_PEERS; ++i) {
        noise[1] = (uint8_t)i;
        CHECK(bc_peer_id(noise, sender));
        size_t len = announce(false, utc + i);
        CHECK(bc_mesh_ingest(s, &l, frame, len, &v) ==
              (i == BC_PEERS ? BC_REJECTED : BC_DISCOVERED));
    }
    CHECK(s->counts.bindings_full == 1 && s->counts.announcements == BC_PEERS);
    noise[1] = 0;
    CHECK(bc_peer_id(noise, sender));
    l.now_ms += BC_REACHABLE_MS + 1;
    CHECK(!bc_mesh_reachable(s->bindings, l.now_ms));
    size_t len = announce(true, utc + 100);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_REJECTED);
    len = announce(false, utc + 100);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_DISCOVERED);
    CHECK(bc_mesh_reachable(s->bindings, l.now_ms));
}

static void queue(void)
{
    reset();
    discover();
    memset(payload, 'A', 20);
    for (unsigned i = 0; i < BC_PENDING + 1; ++i) {
        size_t len = sign_frame(frame, BC_PUBLIC, NULL, utc + i, 20, false, false);
        CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_RECEIVED);
    }
    CHECK(s->counts.queue_full == 1 && s->counts.scheduled == BC_PENDING + 1);
    bc_mesh_disconnect(s, 4);
    for (unsigned i = 0; i < BC_PENDING; ++i) {
        CHECK(poll_after(i ? 0 : 220) && mask == 2 && out[2] == 5);
        bc_decoded_t d;
        CHECK(bc_decode(tx, out, n, &d) && bc_verify(tx, &d.packet, pk));
    }
    CHECK(!poll_after(0));
    size_t len = sign_frame(frame, BC_PUBLIC, NULL, utc + 70, 20, false, false);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_RECEIVED);
    bc_mesh_cancel(s);
    CHECK(!poll_after(300));
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_DUPLICATE);
    CHECK(!poll_after(300));
    len = sign_frame(frame, BC_PUBLIC, NULL, utc + 71, 20, false, false);
    CHECK(bc_mesh_ingest(s, &l, frame, len, &v) == BC_RECEIVED);
    bc_mesh_disconnect(s, 6);
    CHECK(!poll_after(300));
}

int main(void)
{
    CHECK(sodium_init() >= 0);
    tx = calloc(1, sizeof *tx);
    s = calloc(1, sizeof *s);
    CHECK(s && tx && !crypto_sign_keypair(pk, sk) && !crypto_sign_keypair(alt_pk, alt_sk));
    CHECK(bc_peer_id(noise, sender));
    android_signature_checks();
    identity();
    clock_checks();
    fragment_path();
    queue();
    capacity();
    bc_mesh_clear(s);
    bc_wire_clear(tx);
    for (size_t i = 0; i < sizeof *s; ++i) {
        if (((const uint8_t *)s)[i]) return 1;
    }
    sodium_memzero(sk, sizeof sk);
    sodium_memzero(pk, sizeof pk);
    sodium_memzero(alt_sk, sizeof alt_sk);
    sodium_memzero(alt_pk, sizeof alt_pk);
    sodium_memzero(noise, sizeof noise);
    free(s);
    free(tx);
    printf("mesh: %lu checks, state bytes %zu, wipe verified\n", checks, sizeof *s);
    return 0;
}

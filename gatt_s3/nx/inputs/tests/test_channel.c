// SPDX-License-Identifier: AGPL-3.0-only
/* Three synthetic endpoints. The only path from the source to the receiver
 * crosses the intermediate worker. No simulated shortcut or socket. */
#include "bc_mesh.h"
#include "bc_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr, "channel failed at line %d\n", __LINE__); exit(1); } } while (0)

static uint8_t input[8192], frame[BC_FRAME_MAX];
static const uint8_t intermediate[8] = {23}, receiver[8] = {42};
static const uint64_t utc = UINT64_C(1800000000000);

static size_t compose(bc_wire_work_t *w, const uint8_t sk[64], const uint8_t sender[8],
                      uint8_t type, uint64_t timestamp, size_t len)
{
    bc_packet_t p = {.version = 1, .sender = sender, .type = type, .ttl = 7, .timestamp = timestamp};
    uint8_t signature[64];
    CHECK(bc_prepare(w, &p, input, len, false));
    CHECK(bc_sign(w, &p, sk, signature));
    p.signature = signature;
    size_t written;
    CHECK(bc_encode(&p, false, frame, sizeof frame, &written));
    return written;
}

static void cross(bc_mesh_t *bridge, bc_mesh_t *sink, uint64_t *now, const uint8_t *raw,
                  size_t len, bc_rx_status_t desired)
{
    bc_link_t l = {.links = 3, .ingress = 1, .central = 2, .self = intermediate,
                   .relay = true, .allow_fragment_relay = true, .utc_ms = utc, .now_ms = *now};
    bc_rx_t v;
    CHECK(bc_mesh_ingest(bridge, &l, raw, len, &v) == desired);
    CHECK(bc_mesh_ingest(bridge, &l, raw, len, &v) == BC_DUPLICATE);
    uint8_t relayed[BC_LINK_VALUE_MAX];
    size_t written;
    uint32_t mask;
    *now += 50;
    CHECK(bc_mesh_poll(bridge, *now, 3, relayed, sizeof relayed, &written, &mask));
    CHECK(mask == 2 && written == len && relayed[2] == 6);
    CHECK(!memcmp(raw, relayed, 2) && !memcmp(raw + 3, relayed + 3, len - 3));
    l.links = 1;
    l.central = 0;
    l.self = receiver;
    l.relay = false;
    l.now_ms = *now;
    CHECK(bc_mesh_ingest(sink, &l, relayed, written, &v) == desired);
    if (desired == BC_RECEIVED) {
        CHECK(v.text.len == sizeof input && !memcmp(v.text.data, input, sizeof input));
        CHECK(v.reassembled && v.decoded.packet.ttl == 0);
    }
    CHECK(!bc_mesh_poll(bridge, *now, 3, relayed, sizeof relayed, &written, &mask));
    CHECK(!bc_mesh_poll(sink, *now, 1, relayed, sizeof relayed, &written, &mask));
}

int main(void)
{
    CHECK(sodium_init() >= 0);
    bc_mesh_t *bridge = calloc(1, sizeof *bridge), *sink = calloc(1, sizeof *sink);
    bc_wire_work_t *source = calloc(1, sizeof *source);
    CHECK(bridge && sink && source);
    uint8_t pk[32], sk[64], noise[32] = {9}, sender[8];
    CHECK(crypto_sign_keypair(pk, sk) == 0 && bc_peer_id(noise, sender));
    const uint8_t name = 'x';
    bc_announce_t a = {.nickname = {&name, 1}, .noise_public_key = {noise, 32},
                        .signing_public_key = {pk, 32}};
    size_t len;
    uint64_t now = 0;
    CHECK(bc_announce_encode(&a, input, sizeof input, &len));
    len = compose(source, sk, sender, BC_ANNOUNCE, utc, len);
    cross(bridge, sink, &now, frame, len, BC_DISCOVERED);
    for (size_t i = 0; i < sizeof input; ++i) input[i] = (uint8_t)('a' + i % 26);
    len = compose(source, sk, sender, BC_PUBLIC, utc + 1, sizeof input);
    sodium_memzero(sk, sizeof sk);
    bc_train_t train;
    const uint8_t synthetic_id[8] = {7};
    CHECK(bc_split_init(source, frame, len, synthetic_id, 244, &train));
    CHECK(train.count == 40);
    for (size_t i = 0; i < train.count; ++i) {
        uint8_t value[244];
        CHECK(bc_split_part(source, &train, i, value, sizeof value, &len));
        cross(bridge, sink, &now, value, len, i + 1 == train.count ? BC_RECEIVED : BC_INCOMPLETE);
    }
    CHECK(bridge->counts.duplicate == 41);
    CHECK(bc_frag_expire(&bridge->fragments, now + BC_FRAG_TIMEOUT_MS + 1) == 0);
    CHECK(bridge->counts.messages == 1 && sink->counts.messages == 1);
    CHECK(bridge->counts.emitted == 41 && sink->counts.emitted == 0);
    CHECK(!sink->counts.dropped && !bridge->counts.dropped);
    CHECK(!sink->counts.queue_full && !bridge->counts.queue_full);
    sodium_memzero(pk, sizeof pk);
    sodium_memzero(noise, sizeof noise);
    bc_wire_clear(source);
    bc_mesh_clear(bridge);
    bc_mesh_clear(sink);
    free(source);
    free(bridge);
    free(sink);
    printf("channel: %lu checks, 3 simulated nodes, 40 fragments, 8192 text bytes, 1 delivery at sink\n", checks);
    return 0;
}

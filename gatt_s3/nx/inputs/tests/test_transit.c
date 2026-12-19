// SPDX-License-Identifier: AGPL-3.0-only
/* Transit checks use synthetic opaque values. No decryption takes place. */
#include "bc_crypto.h"
#include "bc_direct.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr, "transit failed at line %d\n", __LINE__); exit(1); } } while (0)

static bc_mesh_t *bridge;
static bc_wire_work_t *tx;
static bc_link_t l;
static const uint8_t self[8] = {23}, target[8] = {42};
static const uint8_t broadcast[8] = {255,255,255,255,255,255,255,255};
static const uint64_t utc = UINT64_C(1800000000000);
static uint8_t sender[8], noise[32] = {3}, pk[32], sk[64];
static uint8_t data[BC_LINK_VALUE_MAX], input[BC_LINK_VALUE_MAX], output[BC_LINK_VALUE_MAX];
static size_t input_len;

static void cleanup(void)
{
    sodium_memzero(sk, sizeof sk);
    sodium_memzero(pk, sizeof pk);
    sodium_memzero(noise, sizeof noise);
    bc_mesh_clear(bridge);
    bc_wire_clear(tx);
    free(bridge);
    free(tx);
}

static void reset(void)
{
    bc_mesh_clear(bridge);
    l = (bc_link_t){ .now_ms = 25, .utc_ms = utc, .self = self, .ingress = 1,
                     .central = 2, .links = 7, .relay = true,
                     .allow_direct_relay = true, .allow_fragment_relay = true };
}

static bc_packet_t packet(uint8_t type, size_t len)
{
    return (bc_packet_t){ .version = 1, .sender = sender, .type = type, .recipient = target,
                          .timestamp = utc, .ttl = 7, .wire_payload = data, .wire_len = len };
}

static void encode(bc_packet_t p, bool sign)
{
    uint8_t sig[64];
    if (sign) {
        CHECK(bc_sign(tx, &p, sk, sig));
        p.signature = sig;
    }
    bool padded = p.type == BC_HANDSHAKE || p.type == BC_ENCRYPTED;
    CHECK(bc_encode(&p, padded, input, sizeof input, &input_len));
}

static bc_rx_status_t receive(void)
{
    bc_rx_t v;
    memset(&v, 0xff, sizeof v);
    bc_rx_status_t status = bc_mesh_ingest(bridge, &l, input, input_len, &v);
    CHECK(!v.decoded.data && !v.decoded.packet.sender && !v.announce.nickname.data &&
          !v.text.data && !v.reassembled);
    return status;
}

static void poll_after(uint64_t ms, uint32_t expected, uint8_t ttl)
{
    size_t n;
    uint32_t mask;
    l.now_ms += ms;
    bool emitted = bc_mesh_poll(bridge, l.now_ms, l.links, output, sizeof output, &n, &mask);
    CHECK(emitted == (expected != 0) && mask == expected);
    if (emitted) {
        CHECK(n == input_len && output[2] == ttl);
        CHECK(!memcmp(input, output, 2) && !memcmp(input + 3, output + 3, n - 3));
    } else CHECK(!n);
}

static void bind_peer(void)
{
    const uint8_t name = 'x';
    bc_announce_t a = { .nickname = {&name, 1}, .noise_public_key = {noise, 32},
                        .signing_public_key = {pk, 32} };
    size_t n;
    CHECK(bc_announce_encode(&a, data, sizeof data, &n));
    bc_packet_t p = packet(BC_ANNOUNCE, n);
    p.recipient = NULL;
    encode(p, true);
    bc_rx_t v;
    l.relay = false;
    CHECK(bc_mesh_ingest(bridge, &l, input, input_len, &v) == BC_DISCOVERED);
    l.relay = true;
    memset(data, 7, sizeof data);
}

static void envelope(void)
{
    reset();
    bc_packet_t p = packet(BC_HANDSHAKE, BC_XX_ONE);
    encode(p, false);
    l.relay = false;
    CHECK(receive() == BC_REJECTED);
    l.relay = true;
    l.allow_direct_relay = false;
    CHECK(receive() == BC_REJECTED);
    l.allow_direct_relay = true;
    l.utc_ms = 0;
    CHECK(receive() == BC_REJECTED);
    l.utc_ms = utc + BC_LIVE_SKEW_MS + 1;
    CHECK(receive() == BC_REJECTED);
    l.utc_ms = utc - BC_LIVE_SKEW_MS - 1;
    CHECK(receive() == BC_REJECTED);
    l.utc_ms = utc;
    input[11] |= 0x10;
    CHECK(receive() == BC_REJECTED);
    input[11] &= 0xef;
    input[2] = 0;
    CHECK(receive() == BC_REJECTED);
    input[2] = 1;
    CHECK(receive() == BC_REJECTED);
    const uint8_t *invalid[] = { NULL, broadcast, self, sender };
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        p.recipient = invalid[i];
        encode(p, false);
        CHECK(receive() == BC_REJECTED);
    }
    p.recipient = target;
    p.sender = self;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
    p.sender = broadcast;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
    p.sender = sender;
    p.type = BC_PUBLIC;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
    CHECK(!bridge->counts.scheduled && !bridge->used);
    poll_after(50, 0, 0);

    p.type = BC_HANDSHAKE;
    for (size_t len = 0; len < 160; ++len) {
        p.wire_len = len;
        encode(p, false);
        if (len == BC_XX_ONE || len == BC_XX_TWO || len == BC_XX_THREE) {
            CHECK(receive() == BC_TRANSIT);
            CHECK(receive() == BC_DUPLICATE);
            poll_after(9, 0, 0);
            poll_after(1, 6, 6);
            CHECK(receive() == BC_DUPLICATE);
        } else CHECK(receive() == BC_REJECTED);
    }
    CHECK(bridge->counts.transit == 3 && bridge->counts.emitted == 3);
    CHECK(!bridge->counts.messages && !bridge->counts.announcements && !bridge->used);
    for (size_t len = 0; len <= BC_NOISE_OVERHEAD; ++len) {
        encode(packet(BC_ENCRYPTED, len), false);
        CHECK(receive() == BC_REJECTED);
    }
    p = packet(BC_ENCRYPTED, BC_NOISE_OVERHEAD + 1);
    p.ttl = 255;
    l.utc_ms = utc + BC_LIVE_SKEW_MS;
    encode(p, false);
    CHECK(receive() == BC_TRANSIT);
    poll_after(19, 0, 0);
    poll_after(1, 6, 6);
}

static void signatures(void)
{
    reset();
    encode(packet(BC_HANDSHAKE, BC_XX_TWO), true);
    CHECK(receive() == BC_REJECTED);
    bind_peer();
    l.allow_direct_relay = false;
    for (unsigned i = 0; i < 2; ++i) {
        bc_packet_t p = packet(i ? BC_ENCRYPTED : BC_HANDSHAKE, BC_XX_TWO);
        encode(p, true);
        CHECK(input_len == 256);
        const size_t last_signature = 30 + p.wire_len + 63;
        input[last_signature] ^= 1;
        CHECK(receive() == BC_REJECTED);
        input[last_signature] ^= 1;
        CHECK(receive() == BC_TRANSIT);
        l.ingress = 2;
        input[30] ^= 4;
        CHECK(receive() == BC_REJECTED);
        input[30] ^= 4;
        input[22] ^= 1;
        CHECK(receive() == BC_REJECTED);
        input[22] ^= 1;
        input[last_signature] ^= 2;
        CHECK(receive() == BC_REJECTED);
        input[last_signature] ^= 2;
        l.ingress = 1;
        poll_after(60, 6, 6);
        bc_decoded_t d;
        CHECK(bc_decode(tx, output, input_len, &d) && bc_verify(tx, &d.packet, pk));
    }
    CHECK(!bridge->counts.cancelled && bridge->counts.transit == 2);
}

static void opacity_domains(void)
{
    reset();
    bind_peer();
    const uint8_t other[8] = {98};
    for (unsigned i = 0; i < 2; ++i) {
        bc_packet_t p = packet(BC_ENCRYPTED, 70);
        p.timestamp += i;
        l.direct = 2;
        encode(p, i == 0);
        CHECK(receive() == BC_TRANSIT);
        /* A copy without the signature or for a different recipient must
         * never withdraw the valid pending ticket on the original peer. */
        l.ingress = 2;
        l.links = 2;
        l.direct = 0;
        if (i) p.recipient = other;
        encode(p, false);
        CHECK(receive() == BC_REJECTED);
        l.links = 7;
        l.ingress = 1;
        p.recipient = target;
        encode(p, i == 0);
        poll_after(60, 2, 6);
    }
    CHECK(!bridge->counts.cancelled && bridge->counts.transit == 2);
}

static void routes(void)
{
    reset();
    bc_packet_t p = packet(BC_ENCRYPTED, 70);
    uint8_t hops[16] = {0};
    memcpy(hops, self, 8);
    hops[8] = 55;
    l.next_hop = 4;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
    p.version = 2;
    uint8_t long_route[64] = {0};
    for (unsigned i = 0; i < 8; ++i) long_route[8 * i] = (uint8_t)(23 + i);
    p.route_count = 8;
    p.route = long_route;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
    p.route_count = 2;
    p.route = hops;
    const uint8_t *invalid[] = { self, target, sender, broadcast };
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        memcpy(hops + 8, invalid[i], 8);
        encode(p, false);
        CHECK(receive() == BC_REJECTED);
    }
    memset(hops + 8, 55, 8);
    hops[0]++;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
    hops[0]--;
    encode(p, false);
    l.next_hop = 6;
    CHECK(receive() == BC_REJECTED);
    l.next_hop = 8;
    CHECK(receive() == BC_REJECTED);
    l.next_hop = 4;
    CHECK(receive() == BC_TRANSIT);
    poll_after(0, 4, 6);
    ++p.timestamp;
    encode(p, false);
    l.next_hop = 0;
    CHECK(receive() == BC_TRANSIT);
    poll_after(60, 6, 6);
    ++p.timestamp;
    encode(p, false);
    l.direct = 6;
    CHECK(receive() == BC_REJECTED);
    l.direct = 1;
    CHECK(receive() == BC_REJECTED);
    l.direct = 2;
    CHECK(receive() == BC_TRANSIT);
    l.ingress = 2;
    l.direct = 0;
    CHECK(receive() == BC_DUPLICATE && bridge->counts.cancelled == 1);
    poll_after(60, 0, 0);

    ++p.timestamp;
    encode(p, false);
    l.ingress = 1;
    CHECK(receive() == BC_TRANSIT);
    l.ingress = 2;
    CHECK(receive() == BC_DUPLICATE);
    poll_after(60, 4, 6);
    ++p.timestamp;
    encode(p, false);
    l.direct = 4;
    CHECK(receive() == BC_TRANSIT);
    bc_mesh_disconnect(bridge, 4);
    poll_after(60, 0, 0);
    ++p.timestamp;
    encode(p, false);
    CHECK(receive() == BC_TRANSIT);
    bc_mesh_cancel(bridge);
    poll_after(60, 0, 0);
}

static void fragments(void)
{
    reset();
    uint8_t raw[BC_LINK_VALUE_MAX], id[8] = {7};
    uint8_t hops[8];
    memcpy(hops, self, 8);
    for (unsigned i = 0; i < 2; ++i) {
        bc_packet_t p = packet(i ? BC_ENCRYPTED : BC_HANDSHAKE, BC_XX_THREE);
        if (i) {
            p.version = 2;
            p.route_count = 1;
            p.route = hops;
        }
        encode(p, false);
        memcpy(raw, input, input_len);
        bc_train_t train;
        id[0]++;
        CHECK(bc_split_init(tx, raw, input_len, id, 168, &train));
        for (size_t j = train.count; j-- > 0;) {
            CHECK(bc_split_part(tx, &train, j, input, sizeof input, &input_len));
            l.allow_direct_relay = false;
            CHECK(receive() == BC_REJECTED);
            l.allow_direct_relay = true;
            l.allow_fragment_relay = false;
            CHECK(receive() == BC_REJECTED);
            l.allow_fragment_relay = true;
            size_t body = (i ? 16u + 16u + 9u : 14u + 16u);
            input[body + 12] = BC_SYNC;
            CHECK(receive() == BC_REJECTED);
            input[body + 12] = BC_FRAGMENT;
            CHECK(receive() == BC_REJECTED);
            input[body + 12] = p.type;
            input[body + 10] = 1;
            CHECK(receive() == BC_REJECTED);
            input[body + 10] = 0;
            if (!j) {
                const size_t zero = body + BC_FRAG_HEADER;
                const size_t bad[] = {0, 1, 3, 11, i ? 16u : 14u, i ? 24u : 22u};
                for (size_t k = 0; k < sizeof bad / sizeof bad[0]; ++k) {
                    input[zero + bad[k]] ^= 0x80;
                    CHECK(receive() == BC_REJECTED);
                    input[zero + bad[k]] ^= 0x80;
                }
                if (i) {
                    input[zero + 33] ^= 2;
                    CHECK(receive() == BC_REJECTED);
                    input[zero + 33] ^= 2;
                }
            }
            CHECK(receive() == BC_TRANSIT);
            CHECK(receive() == BC_DUPLICATE);
            poll_after(60, 6, 6);
        }
    }
    CHECK(!bridge->counts.incomplete && !bridge->counts.messages && !bridge->used);
    for (size_t i = 0; i < BC_FRAG_SLOT_COUNT; ++i) CHECK(!bridge->fragments.slots[i].total);

    /* A complete signed frame carried inside one unsigned wrapper is
     * immediately verifiable. Never forward a known bad inner signature. */
    bind_peer();
    encode(packet(BC_HANDSHAKE, BC_XX_ONE), true);
    memcpy(raw, input, input_len);
    uint8_t part[BC_LINK_VALUE_MAX];
    const size_t n = bc_frag_encode(part, sizeof part, id, BC_HANDSHAKE, raw, input_len,
                                    input_len, 0);
    CHECK(n == 256 + BC_FRAG_HEADER);
    bc_packet_t p = packet(BC_FRAGMENT, n);
    p.wire_payload = part;
    encode(p, true);
    CHECK(receive() == BC_REJECTED);
    part[BC_FRAG_HEADER + 63] ^= 1;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
    part[BC_FRAG_HEADER + 63] ^= 1;
    encode(p, false);
    CHECK(receive() == BC_TRANSIT);
    poll_after(60, 6, 6);

    /* A second part that carries padding alone cannot hide a bad signature. */
    part[11] = 2;
    p.wire_len = BC_FRAG_HEADER + 134;
    part[BC_FRAG_HEADER + 63] ^= 1;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
    part[BC_FRAG_HEADER + 63] ^= 1;
    part[BC_FRAG_HEADER + 133] ^= 1;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
    part[BC_FRAG_HEADER + 133] ^= 1;
    encode(p, false);
    CHECK(receive() == BC_TRANSIT);
    poll_after(60, 6, 6);

    /* The compressed length prefix is visible before a complete body. */
    p.wire_len = BC_FRAG_HEADER + 32;
    part[BC_FRAG_HEADER + 11] |= 4;
    part[BC_FRAG_HEADER + 30] = part[BC_FRAG_HEADER + 31] = 255;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
    part[11] = 1;
    p.wire_len = BC_FRAG_HEADER + 1;
    encode(p, false);
    CHECK(receive() == BC_REJECTED);
}

/* A late M3 can otherwise arrive after the ciphertext that depends on it.
 * Exercise the extremes of the relay jitter interval without using a clock. */
static void ordering(void)
{
    reset();
    bc_packet_t m3 = packet(BC_HANDSHAKE, BC_XX_THREE);
    bc_packet_t proof = packet(BC_ENCRYPTED, 56);
    l.jitter = UINT32_MAX;
    encode(m3, false);
    CHECK(receive() == BC_TRANSIT);
    l.jitter = 0;
    encode(proof, false);
    CHECK(receive() == BC_TRANSIT);
    poll_after(20, 0, 0);
    encode(m3, false);
    poll_after(15, 6, 6);
    encode(proof, false);
    poll_after(0, 6, 6);
}

static void pressure(void)
{
    reset();
    bc_packet_t p = packet(BC_ENCRYPTED, 56);
    for (size_t i = 0; i <= BC_PENDING; ++i) {
        ++p.timestamp;
        encode(p, false);
        CHECK(receive() == (i == BC_PENDING ? BC_REJECTED : BC_TRANSIT));
    }
    CHECK(bridge->counts.queue_full == 1 && bridge->counts.transit == BC_PENDING);
    poll_after(BC_RELAY_INGRESS_MS + 1, 0, 0);
    CHECK(bridge->counts.queue_expired == BC_PENDING && !bridge->counts.emitted);
}

int main(void)
{
    CHECK(sodium_init() >= 0);
    CHECK(atexit(cleanup) == 0);
    bridge = calloc(1, sizeof *bridge);
    tx = calloc(1, sizeof *tx);
    CHECK(bridge && tx && !crypto_sign_keypair(pk, sk) && bc_peer_id(noise, sender));
    memset(data, 7, sizeof data);
    envelope();
    signatures();
    opacity_domains();
    routes();
    fragments();
    ordering();
    pressure();
    printf("transit: %lu checks, worker bytes %zu\n", checks, sizeof *bridge);
    return 0;
}

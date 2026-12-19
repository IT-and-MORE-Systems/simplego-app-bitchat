// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_wire.h"
#include "bc_direct.h"
#include "bc_crypto.h"
#include "apple_vectors.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr, "wire: failed at line %d\n", __LINE__); exit(1); } } while (0)
#define COUNT(x) (sizeof(x) / sizeof((x)[0]))
static bc_wire_work_t *work;
static uint8_t input[BC_FRAME_MAX], output[BC_FRAME_MAX];

static void apple(void)
{
    bc_decoded_t d;
    uint8_t id[8];
    size_t n = 0;
    CHECK(bc_peer_id(sample_pk, id) && !sodium_memcmp(id, sample_id, 8));
    /* Public peerID.fingerprintHex in Apple's pinned wire vector set. */
    static const uint8_t expected[32] = {
        0x00, 0xe9, 0x88, 0x67, 0x7e, 0xec, 0xf9, 0x4c,
        0x0b, 0xb9, 0x23, 0x33, 0x71, 0xc7, 0xc0, 0xd6,
        0xf4, 0xdb, 0x8e, 0xbd, 0xcd, 0xec, 0xb7, 0xc5,
        0xeb, 0xaa, 0x66, 0x6f, 0x17, 0x24, 0x92, 0x27,
    };
    uint8_t full[32];
    CHECK(bc_fingerprint(sample_pk, full));
    CHECK(!sodium_memcmp(full, expected, 32));
    CHECK(!sodium_memcmp(full, id, 8));
    sodium_memzero(full, sizeof full);
    for (size_t i = 0; i < COUNT(block_cases); ++i) {
        const struct block_case *x = block_cases + i;
        CHECK(bc_padding_target(x->input, x->signing) == x->target);
    }
    for (size_t i = 0; i < COUNT(encoding_cases); ++i) {
        const struct encoding_case *x = encoding_cases + i;
        for (size_t j = 0; j < x->len; ++j) CHECK(!bc_decode(work, x->raw, j, &d));
        CHECK(bc_decode(work, x->raw, x->len, &d) && !d.padding);
        CHECK(bc_encode(&d.packet, true, output, sizeof output, &n));
        CHECK(n == x->padded_len && !memcmp(output, x->padded, n));
        CHECK(bc_decode(work, x->padded, x->padded_len, &d));
        CHECK(d.padding == x->padded_len - x->len);
        CHECK(bc_encode(&d.packet, false, output, sizeof output, &n));
        CHECK(n == x->len && !memcmp(x->raw, output, n));
        CHECK(!bc_encode(&d.packet, false, output, x->len - 1, &n) && !n);
        for (size_t j = x->len; j < x->padded_len; ++j) {
            memcpy(input, x->padded, x->padded_len);
            input[j] ^= 0x80;
            CHECK(!bc_decode(work, input, x->padded_len, &d));
        }
    }
    for (size_t i = 0; i < COUNT(verification_cases); ++i) {
        const struct verification_case *x = verification_cases + i;
        CHECK(bc_decode(work, x->wire, x->len, &d));
        CHECK(d.len == x->plain_len && !memcmp(d.data, x->plain, d.len));
        CHECK(d.packet.compressed == x->compressed);
        CHECK(bc_preimage(&d.packet, output, sizeof output, &n));
        CHECK(n == x->pre_len && !memcmp(output, x->preimage, n));
        CHECK(bc_verify(work, &d.packet, signing_pk));
        uint8_t a[32], b[32];
        CHECK(bc_digest(work, &d, a));
        d.packet.ttl = x->ttl;
        d.packet.rsr = x->rsr;
        CHECK(bc_encode(&d.packet, false, output, sizeof output, &n));
        CHECK(n == x->relay_len && !memcmp(output, x->relay, n));
        CHECK(bc_decode(work, output, n, &d) && bc_verify(work, &d.packet, signing_pk));
        CHECK(bc_digest(work, &d, b) && !sodium_memcmp(a, b, sizeof a));
        d.packet.timestamp++;
        CHECK(!bc_verify(work, &d.packet, signing_pk));
        d.packet.timestamp--;
        output[n - 1] ^= 1;
        CHECK(!bc_verify(work, &d.packet, signing_pk));
    }
}

static void invalid(void)
{
    bc_decoded_t d;
    size_t n;
    CHECK(!bc_decode(work, NULL, 0, &d));
    CHECK(!bc_decode(work, input, SIZE_MAX, &d));
    CHECK(!bc_decode(work, raw0, sizeof raw0, NULL));
    for (unsigned f = 0; f < 256; ++f) {
        memcpy(input, raw0, sizeof raw0);
        input[11] = (uint8_t)f;
        CHECK(bc_decode(work, input, sizeof raw0, &d) == (f == 0 || f == 16));
    }
    memcpy(input, raw2, sizeof raw2);
    memset(input + 12, 0xff, 4);
    CHECK(!bc_decode(work, input, sizeof raw2, &d));
    memcpy(input, raw2, sizeof raw2);
    input[32] = 0;
    CHECK(!bc_decode(work, input, sizeof raw2, &d));
    memcpy(input, wire0, sizeof wire0);
    CHECK(bc_decode(work, input, sizeof wire0, &d));
    size_t offset = (size_t)(d.packet.wire_payload - input);
    input[offset + 1] ^= 1;
    CHECK(!bc_decode(work, input, sizeof wire0, &d));
    CHECK(!d.data && !d.packet.sender);
    memcpy(input, wire0, sizeof wire0);
    ++input[13];
    input[sizeof wire0] = 0;
    CHECK(!bc_decode(work, input, sizeof wire0 + 1, &d));
    bc_packet_t p = {.version = 1, .type = BC_PUBLIC, .sender = input};
    CHECK(!bc_prepare(work, &p, input, SIZE_MAX, true));
    p.wire_len = SIZE_MAX;
    p.wire_payload = input;
    CHECK(!bc_encode(&p, true, output, sizeof output, &n) && !n);
    p.wire_len = sizeof input;
    CHECK(!bc_encode(&p, false, output, sizeof output, &n));
    p.wire_len -= 22;
    CHECK(bc_encode(&p, false, output, sizeof output, &n) && n == BC_FRAME_MAX);
    CHECK(bc_decode(work, output, n, &d) && d.len == sizeof input - 22);
    p.wire_len = 2;
    p.route_count = 1;
    p.route = input;
    CHECK(!bc_encode(&p, false, output, sizeof output, &n));
    p.version = 2;
    p.type = 0x28;
    CHECK(!bc_encode(&p, false, output, sizeof output, &n));
}

static void local_roundtrip(void)
{
    uint8_t pk[32], sk[64], sig[64];
    CHECK(crypto_sign_keypair(pk, sk) == 0);
    for (unsigned i = 0; i < 128; ++i) {
        size_t len = i == 127 ? sizeof input : 100u + i * 120u;
        memset(input, (int)i, len);
        bc_packet_t p = {
            .type = BC_PUBLIC, .version = (i & 1) ? 2 : 1, .ttl = 7,
            .timestamp = UINT64_MAX - i, .sender = sample_id, .recipient = (i & 2) ? sample_id : NULL
        };
        CHECK(bc_prepare(work, &p, input, len, (i & 4) != 0));
        CHECK(p.compressed == !!(i & 4));
        CHECK(bc_sign(work, &p, sk, sig));
        p.signature = sig;
        size_t n;
        CHECK(bc_encode(&p, (i & 8) != 0, output, sizeof output, &n));
        bc_decoded_t d;
        CHECK(bc_decode(work, output, n, &d));
        CHECK(d.len == len && !memcmp(d.data, input, len));
        CHECK(d.packet.timestamp == p.timestamp && bc_verify(work, &d.packet, pk));
        CHECK(!bc_verify(work, &d.packet, signing_pk));
    }
    /* Legacy iOS signature over wire-padded unsigned data at length 600. */
    bc_packet_t legacy = {.version = 1, .type = BC_PUBLIC, .sender = sample_id,
                          .wire_payload = input, .wire_len = 578};
    size_t n;
    CHECK(bc_encode(&legacy, true, output, sizeof output, &n) && n == 768);
    CHECK(crypto_sign_detached(sig, NULL, output, n, sk) == 0);
    sodium_memzero(sk, sizeof sk);
    legacy.signature = sig;
    CHECK(bc_verify(work, &legacy, pk));
    sig[7] ^= 1;
    CHECK(!bc_verify(work, &legacy, pk));
    sodium_memzero(pk, sizeof pk);
}

int main(void)
{
    CHECK(sodium_init() >= 0);
    work = calloc(1, sizeof *work);
    CHECK(work);
    apple();
    invalid();
    local_roundtrip();
    size_t peak = work->peak;
    bc_wire_clear(work);
    free(work);
    printf("wire: %lu checks, 3 wire pairs, 3 signature and relay vectors, 29 padding targets, arena peak %zu bytes\n", checks, peak);
    return 0;
}

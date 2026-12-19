// SPDX-License-Identifier: AGPL-3.0-only
// Test data provenance and release hashes are listed in docs/FRAGMENTS.md.
#include "bc_frag.h"
#include "bc_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Synthetic release fixtures, no captures or credentials. */
static const uint8_t apple_frame[] = {
    0x01, 0x02, 0x05, 0x00, 0x00, 0x01, 0x9a, 0xd2, 0x0f, 0x28, 0x00, 0x00,
    0x00, 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x6b, 0x43,
    0xfc, 0x37, 0x73, 0x0d, 0xbd, 0x2b, 0xc2, 0x89, 0x42, 0x6b, 0x30, 0x6a,
    0x10, 0x59, 0xfe, 0x6f, 0x3f, 0xcf, 0xbf, 0x56, 0xcc, 0x20, 0x1c, 0xc6,
    0x98, 0xa2, 0x23, 0x10, 0x3f, 0xc1, 0xa7, 0x68, 0x3b, 0x42, 0x06, 0x27,
    0xa0, 0xe4, 0x7b, 0xbf, 0x63, 0x67, 0xab, 0x84, 0x83, 0x0f, 0x3e, 0xa8,
    0x76, 0x9c, 0xc9, 0xf7, 0xe6, 0xb0, 0x32, 0x7e, 0x77, 0x56, 0x65, 0xca,
    0x3f, 0x0b, 0x7f, 0xfa, 0x9c, 0x5d, 0xbe, 0x2b, 0xd2, 0xd5, 0x36, 0xdc,
    0xdb, 0x9e, 0xa8, 0x19, 0x0f, 0x69, 0xb6, 0x39, 0x42, 0x61, 0xed, 0x26,
    0xd4, 0xbd, 0x30, 0xf4, 0xb3, 0x7d, 0xcc, 0xa5, 0xae, 0x30, 0x7f, 0xb5,
    0x42, 0x9a, 0x2f, 0x47, 0x34, 0x3b, 0x0e, 0x59, 0xd6, 0x5b, 0x38, 0x70,
    0x03, 0x6c, 0x09, 0x26, 0xdf, 0xff, 0x39, 0x97, 0x07, 0x97, 0x71, 0xe2,
    0x60, 0xc5, 0x9e, 0x7b, 0xdc, 0xa6,
};
static const uint8_t apple_0[] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x00, 0x00, 0x03,
    0x02, 0x01, 0x02, 0x05, 0x00, 0x00, 0x01, 0x9a, 0xd2, 0x0f, 0x28, 0x00,
    0x00, 0x00, 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x6b,
    0x43, 0xfc, 0x37, 0x73, 0x0d, 0xbd, 0x2b, 0xc2, 0x89, 0x42, 0x6b, 0x30,
    0x6a, 0x10, 0x59, 0xfe, 0x6f, 0x3f, 0xcf, 0xbf, 0x56, 0xcc, 0x20, 0x1c,
    0xc6, 0x98, 0xa2, 0x23, 0x10, 0x3f, 0xc1, 0xa7, 0x68, 0x3b, 0x42, 0x06,
    0x27, 0xa0, 0xe4, 0x7b, 0xbf,
};
static const uint8_t apple_1[] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x01, 0x00, 0x03,
    0x02, 0x63, 0x67, 0xab, 0x84, 0x83, 0x0f, 0x3e, 0xa8, 0x76, 0x9c, 0xc9,
    0xf7, 0xe6, 0xb0, 0x32, 0x7e, 0x77, 0x56, 0x65, 0xca, 0x3f, 0x0b, 0x7f,
    0xfa, 0x9c, 0x5d, 0xbe, 0x2b, 0xd2, 0xd5, 0x36, 0xdc, 0xdb, 0x9e, 0xa8,
    0x19, 0x0f, 0x69, 0xb6, 0x39, 0x42, 0x61, 0xed, 0x26, 0xd4, 0xbd, 0x30,
    0xf4, 0xb3, 0x7d, 0xcc, 0xa5, 0xae, 0x30, 0x7f, 0xb5, 0x42, 0x9a, 0x2f,
    0x47, 0x34, 0x3b, 0x0e, 0x59,
};
static const uint8_t apple_2[] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x02, 0x00, 0x03,
    0x02, 0xd6, 0x5b, 0x38, 0x70, 0x03, 0x6c, 0x09, 0x26, 0xdf, 0xff, 0x39,
    0x97, 0x07, 0x97, 0x71, 0xe2, 0x60, 0xc5, 0x9e, 0x7b, 0xdc, 0xa6,
};
static const uint8_t android[] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x00, 0x01, 0x00, 0x03,
    0x02, 0xaa, 0xbb,
};

static unsigned checks;
#define CHECK(expr) do { \
    ++checks; \
    if (!(expr)) { \
        fprintf(stderr, "fragment_failure_line=%d\n", __LINE__); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static const uint8_t stream_id[8] = {1, 2, 3, 4, 5, 6, 7, 8};
static const bc_frag_meta_t sender = {
    .sender = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88},
    .timestamp = UINT64_C(1764460800000), .ttl = 5
};

static bool empty(const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; ++i) {
        if (b[i] != 0) {
            return false;
        }
    }
    return true;
}

static void test_release_vectors(bc_frag_pool_t *pool)
{
    const uint8_t *const expected[] = {apple_0, apple_1, apple_2};
    const size_t lengths[] = {sizeof apple_0, sizeof apple_1, sizeof apple_2};
    uint8_t encoded[BC_FRAG_PAYLOAD_MAX], out[sizeof apple_frame];
    bc_frag_view_t v;
    size_t written;
    CHECK(bc_frag_count(sizeof apple_frame, 64) == 3);
    for (size_t i = 0; i < 3; ++i) {
        size_t n = bc_frag_encode(encoded, sizeof encoded, stream_id, 2,
                                  apple_frame, sizeof apple_frame, 64, i);
        CHECK(n == lengths[i]);
        CHECK(memcmp(encoded, expected[i], n) == 0);
        CHECK(bc_frag_parse(expected[i], n, &v));
        CHECK(v.index == i && v.total == 3 && v.original_type == 2);
        CHECK(memcmp(v.id, stream_id, sizeof stream_id) == 0);
        CHECK(v.data == expected[i] + 13 && v.len == n - 13);
    }
    for (size_t i = 3; i-- > 0;) {
        const bc_frag_result_t status = bc_frag_push(pool, &sender, expected[i], lengths[i],
                                                     1, out, sizeof out, &written);
        CHECK(status == (i ? BC_FRAG_STORED : BC_FRAG_COMPLETE));
        CHECK(written == (i ? 0u : sizeof apple_frame));
    }
    CHECK(memcmp(out, apple_frame, sizeof out) == 0);
    CHECK(empty(pool, sizeof *pool));

    CHECK(bc_frag_parse(android, sizeof android, &v));
    CHECK(v.index == 1 && v.total == 3 && v.original_type == 2 && v.len == 2);
    CHECK(v.data[0] == 0xaa && v.data[1] == 0xbb);
    const uint8_t frame[] = {0, 0, 0xaa, 0xbb, 0};
    CHECK(bc_frag_encode(encoded, sizeof encoded, android, 2,
                         frame, sizeof frame, 2, 1) == sizeof android);
    CHECK(memcmp(encoded, android, sizeof android) == 0);
}

static void test_bad_inputs(bc_frag_pool_t *pool)
{
    uint8_t b[BC_FRAG_PAYLOAD_MAX + 1] = {0};
    uint8_t out[sizeof apple_frame] = {0};
    bc_frag_view_t v;
    size_t written = 1;
    memcpy(b, apple_0, sizeof apple_0);
    for (size_t n = 0; n <= BC_FRAG_HEADER; ++n) {
        CHECK(!bc_frag_parse(b, n, &v));
        CHECK(bc_frag_push(pool, &sender, b, n, 0, out, sizeof out, &written) == BC_FRAG_INVALID);
        CHECK(written == 0);
    }
    CHECK(!bc_frag_parse(NULL, 14, &v));
    CHECK(!bc_frag_parse(b, 14, NULL));
    CHECK(!bc_frag_parse(b, sizeof b, &v));
    CHECK(!bc_frag_parse(b, SIZE_MAX, &v));
    CHECK(!v.data && !v.len);
    CHECK(bc_frag_parse(b, BC_FRAG_PAYLOAD_MAX, &v));
    CHECK(v.len == BC_FRAG_CHUNK_MAX);
    b[11] = 0;
    CHECK(!bc_frag_parse(b, 14, &v));
    b[10] = b[11] = 1; /* Android FragmentManagerTest rejects total=257. */
    CHECK(!bc_frag_parse(b, 14, &v));
    b[11] = 0;
    b[9] = 0xff;
    CHECK(bc_frag_parse(b, 14, &v));
    CHECK(v.index == 255 && v.total == 256);
    b[8] = 1;
    b[9] = 0;
    CHECK(!bc_frag_parse(b, 14, &v));
    b[8] = 0;
    b[12] = 0x20;
    CHECK(!bc_frag_parse(b, 14, &v));
    CHECK(bc_frag_push(NULL, &sender, b, 14, 0, out, sizeof out, &written) == BC_FRAG_INVALID);
    CHECK(bc_frag_push(pool, NULL, b, 14, 0, out, sizeof out, &written) == BC_FRAG_INVALID);
    CHECK(bc_frag_push(pool, &sender, b, 14, 0, NULL, 0, &written) == BC_FRAG_INVALID);
    CHECK(bc_frag_push(pool, &sender, b, 14, 0, out, sizeof out, NULL) == BC_FRAG_INVALID);
    CHECK(bc_frag_expire(NULL, 1) == 0);
    bc_frag_clear(NULL);
    CHECK(!bc_frag_count(0, 8));
    CHECK(!bc_frag_count(8, 0));
    CHECK(!bc_frag_count(257, 1));
    CHECK(!bc_frag_count(SIZE_MAX, 8));
    CHECK(!bc_frag_count(99, SIZE_MAX));
    CHECK(!bc_frag_count(BC_FRAG_FRAME_MAX + 1, 256));
    CHECK(!bc_frag_count(20, BC_FRAG_CHUNK_MAX + 1));
    CHECK(!bc_frag_encode(out, sizeof out, stream_id, 2, b, 2, 1, SIZE_MAX));
    CHECK(!bc_frag_encode(out, 13, stream_id, 2, b, 2, 1, 0));
    CHECK(!bc_frag_encode(out, sizeof out, stream_id, 0x20, b, 2, 1, 0));
    CHECK(!bc_frag_encode(NULL, sizeof out, stream_id, 2, b, 2, 1, 0));
    CHECK(!bc_frag_encode(out, sizeof out, NULL, 2, b, 2, 1, 0));
    CHECK(!bc_frag_encode(out, sizeof out, stream_id, 2, NULL, 2, 1, 0));
    CHECK(empty(pool, sizeof *pool) && empty(out, sizeof out));
}

static void test_conflicts(bc_frag_pool_t *pool)
{
    uint8_t b[sizeof apple_0 + 1] = {0}, out[sizeof apple_frame] = {0};
    uint8_t broadcast[8];
    memset(broadcast, 0xff, sizeof broadcast);
    size_t written;
    bc_frag_meta_t m = sender;
    memcpy(b, apple_0, sizeof apple_0);
    CHECK(bc_frag_push(pool, &m, b, sizeof apple_0, 0, out, sizeof out, &written) == BC_FRAG_STORED);
    m.recipient = broadcast;
    m.ttl = 3;
    CHECK(bc_frag_push(pool, &m, b, sizeof apple_0, 1, out, sizeof out, &written) == BC_FRAG_DUPLICATE);
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 2, out, sizeof out, &written) == BC_FRAG_CONFLICT);
    const size_t fields[] = {11, 12, 13, sizeof apple_0 - 1};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        b[fields[i]] ^= 1;
        CHECK(bc_frag_push(pool, &m, b, sizeof apple_0, 3, out, sizeof out, &written) == BC_FRAG_CONFLICT);
        b[fields[i]] ^= 1;
    }
    m.recipient = stream_id;
    CHECK(bc_frag_push(pool, &m, b, sizeof apple_0, 3, out, sizeof out, &written) == BC_FRAG_CONFLICT);
    m = sender;
    ++m.timestamp;
    CHECK(bc_frag_push(pool, &m, b, sizeof apple_0, 3, out, sizeof out, &written) == BC_FRAG_CONFLICT);
    CHECK(bc_frag_push(pool, &sender, apple_2, sizeof apple_2, 4, out, sizeof out, &written) == BC_FRAG_STORED);
    CHECK(bc_frag_push(pool, &sender, apple_1, sizeof apple_1, 5, out, sizeof out - 1, &written) == BC_FRAG_OUTPUT);
    CHECK(!written && empty(out, sizeof out));
    CHECK(bc_frag_push(pool, &sender, apple_1, sizeof apple_1, 6, out, sizeof out, &written) == BC_FRAG_COMPLETE);
    CHECK(written == sizeof apple_frame && !memcmp(out, apple_frame, sizeof out));
    CHECK(empty(pool, sizeof *pool));
}

static void test_expiration(bc_frag_pool_t *pool)
{
    uint8_t out[sizeof apple_frame];
    size_t n;
    CHECK(bc_frag_push(pool, &sender, apple_0, sizeof apple_0, 10, out, sizeof out, &n) == BC_FRAG_STORED);
    CHECK(bc_frag_push(pool, &sender, apple_1, sizeof apple_1, 30008, out, sizeof out, &n) == BC_FRAG_STORED);
    CHECK(bc_frag_push(pool, &sender, apple_0, sizeof apple_0, 30009, out, sizeof out, &n) == BC_FRAG_DUPLICATE);
    CHECK(bc_frag_expire(pool, 30009) == 0);
    CHECK(bc_frag_push(pool, &sender, apple_2, sizeof apple_2, 30010, out, sizeof out, &n) == BC_FRAG_STORED);
    CHECK(pool->expired == 1);
    CHECK(bc_frag_expire(pool, 60010) == 1);
    CHECK(pool->expired == 2 && empty(pool->slots, sizeof pool->slots));
    CHECK(bc_frag_push(pool, &sender, apple_0, sizeof apple_0, UINT64_MAX - 100, out, sizeof out, &n)
          == BC_FRAG_STORED);
    CHECK(bc_frag_expire(pool, 29898) == 0);
    CHECK(bc_frag_expire(pool, 29899) == 1);
    CHECK(pool->expired == 3);
    bc_frag_clear(pool);
    CHECK(empty(pool, sizeof *pool));
}

static void test_isolation(bc_frag_pool_t *pool)
{
    uint8_t out[16];
    uint8_t first[] = {1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 2, 2, 1};
    uint8_t last[]  = {1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 0, 2, 2, 2};
    bc_frag_meta_t other = sender;
    size_t n;
    for (unsigned mode = 0; mode < 2; ++mode) {
        other = sender;
        if (mode == 0) {
            other.sender[7] ^= 1;
        } else {
            other.scope = 999;
        }
        CHECK(bc_frag_push(pool, &sender, first, sizeof first, 1, out, sizeof out, &n) == BC_FRAG_STORED);
        const bool room = BC_FRAG_SLOT_COUNT >= 2 && (mode == 0 || BC_FRAG_PER_SENDER >= 2);
        CHECK(bc_frag_push(pool, &other, last, sizeof last, 2, out, sizeof out, &n)
              == (room ? BC_FRAG_STORED : BC_FRAG_FULL));
        CHECK(bc_frag_push(pool, &sender, last, sizeof last, 3, out, sizeof out, &n) == BC_FRAG_COMPLETE);
        CHECK(n == 2 && out[0] == 1 && out[1] == 2);
        if (room) {
            first[13] = 3;
            CHECK(bc_frag_push(pool, &other, first, sizeof first, 4, out, sizeof out, &n) == BC_FRAG_COMPLETE);
            CHECK(n == 2 && out[0] == 3 && out[1] == 2);
            first[13] = 1;
        }
        CHECK(empty(pool, sizeof *pool));
    }
    const size_t limit = BC_FRAG_PER_SENDER < BC_FRAG_SLOT_COUNT ? BC_FRAG_PER_SENDER : BC_FRAG_SLOT_COUNT;
    for (size_t i = 0; i <= limit; ++i) {
        first[0] = (uint8_t)i;
        CHECK(bc_frag_push(pool, &sender, first, sizeof first, 5, out, sizeof out, &n)
              == (i == limit ? BC_FRAG_FULL : BC_FRAG_STORED));
    }
    bc_frag_clear(pool);
    first[0] = 1;
    for (size_t i = 0; i <= BC_FRAG_SLOT_COUNT; ++i) {
        other.sender[0] = (uint8_t)i;
        CHECK(bc_frag_push(pool, &other, first, sizeof first, 6, out, sizeof out, &n)
              == (i == BC_FRAG_SLOT_COUNT ? BC_FRAG_FULL : BC_FRAG_STORED));
    }
    first[11] = 1; /* A complete singleton does not displace any pending set. */
    CHECK(bc_frag_push(pool, &other, first, sizeof first, 7, out, 0, &n) == BC_FRAG_OUTPUT);
    CHECK(bc_frag_push(pool, &other, first, sizeof first, 7, out, 1, &n) == BC_FRAG_COMPLETE);
    CHECK(n == 1 && out[0] == 1);
    other.sender[0] = 0;
    CHECK(bc_frag_push(pool, &other, last, sizeof last, 8, out, sizeof out, &n) == BC_FRAG_COMPLETE);
    CHECK(n == 2 && out[0] == 1 && out[1] == 2);
    bc_frag_clear(pool);
    CHECK(empty(pool, sizeof *pool));
}

static void test_sync(bc_frag_pool_t *pool)
{
    uint8_t out[16];
    uint8_t b[] = {1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 2, 0x21, 1};
    bc_frag_meta_t m = sender;
    size_t n;
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 0, out, sizeof out, &n) == BC_FRAG_INVALID);
    m.ttl = 0;
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 0, out, sizeof out, &n) == BC_FRAG_INVALID);
    m.scope = 100;
    m.rsr = true;
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 0, out, sizeof out, &n) == BC_FRAG_INVALID);
    m.rsr = false;
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 0, out, sizeof out, &n) == BC_FRAG_STORED);
    b[9] = 1;
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 1, out, sizeof out, &n) == BC_FRAG_COMPLETE);
    b[12] = 2;
    m.rsr = true;
    m.scope = 0;
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 1, out, sizeof out, &n) == BC_FRAG_INVALID);
    m.scope = 100;
    m.ttl = 1;
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 1, out, sizeof out, &n) == BC_FRAG_INVALID);
    m.ttl = 0;
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 1, out, sizeof out, &n) == BC_FRAG_STORED);
    m.rsr = false;
    b[9] = 0;
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 1, out, sizeof out, &n) == BC_FRAG_CONFLICT);
    m.rsr = true;
    CHECK(bc_frag_push(pool, &m, b, sizeof b, 1, out, sizeof out, &n) == BC_FRAG_COMPLETE);
    CHECK(empty(pool, sizeof *pool));
}

static void test_maximum(bc_frag_pool_t *pool)
{
    uint8_t *frame = malloc(BC_FRAG_FRAME_MAX);
    uint8_t *out = malloc(BC_FRAG_FRAME_MAX);
    uint8_t b[BC_FRAG_PAYLOAD_MAX];
    CHECK(frame && out);
    for (size_t i = 0; i < BC_FRAG_FRAME_MAX; ++i) {
        frame[i] = (uint8_t)(i ^ (i >> 8));
    }
    size_t written;
    const size_t sizes[] = {64, 65, 454, 462, 469, BC_FRAG_CHUNK_MAX};
    CHECK(bc_frag_count(BC_FRAG_FRAME_MAX, 64) == BC_FRAG_MAX_COUNT);
    CHECK(!bc_frag_count(BC_FRAG_FRAME_MAX, 63));
    for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; ++k) {
        const size_t count = bc_frag_count(BC_FRAG_FRAME_MAX, sizes[k]);
        for (size_t j = 0; j < count; ++j) {
            const size_t i = j % 2 ? count - 1 - j / 2 : j / 2;
            const size_t len = bc_frag_encode(b, sizeof b, stream_id, 2,
                                              frame, BC_FRAG_FRAME_MAX, sizes[k], i);
            CHECK(len > 13 && len <= BC_FRAG_PAYLOAD_MAX);
            const bc_frag_result_t status = bc_frag_push(pool, &sender, b, len, j,
                                                        out, BC_FRAG_FRAME_MAX, &written);
            CHECK(status == (j + 1 == count ? BC_FRAG_COMPLETE : BC_FRAG_STORED));
        }
        CHECK(written == BC_FRAG_FRAME_MAX && !memcmp(frame, out, BC_FRAG_FRAME_MAX));
        CHECK(empty(pool, sizeof *pool));
    }
    /* Leave 64 bytes for the final fragment. The attacker supplies 65 first. */
    for (size_t i = 0; i < BC_FRAG_MAX_COUNT; ++i) {
        size_t len = bc_frag_encode(b, sizeof b, stream_id, 2,
                                    frame, BC_FRAG_FRAME_MAX, 64, i);
        CHECK(len == 77);
        if (i + 1 < BC_FRAG_MAX_COUNT) {
            CHECK(bc_frag_push(pool, &sender, b, len, i, out, BC_FRAG_FRAME_MAX, &written)
                  == BC_FRAG_STORED);
        } else {
            b[len] = 9;
            CHECK(bc_frag_push(pool, &sender, b, len + 1, i, out, BC_FRAG_FRAME_MAX, &written)
                  == BC_FRAG_TOO_LARGE);
            CHECK(!written);
            CHECK(bc_frag_push(pool, &sender, b, len, i, out, BC_FRAG_FRAME_MAX, &written)
                  == BC_FRAG_COMPLETE);
        }
    }
    CHECK(written == BC_FRAG_FRAME_MAX && !memcmp(frame, out, BC_FRAG_FRAME_MAX));
    CHECK(empty(pool, sizeof *pool));
    free(frame);
    free(out);
}

static void test_in_place_and_uneven(bc_frag_pool_t *pool)
{
    uint8_t b[sizeof apple_frame + BC_FRAG_HEADER] = {0};
    size_t n;
    memcpy(b, apple_frame, sizeof apple_frame);
    CHECK(bc_frag_encode(b, sizeof b, stream_id, 2, b, sizeof apple_frame, sizeof apple_frame, 0)
          == sizeof b);
    CHECK(bc_frag_push(pool, &sender, b, sizeof b, 0, b, sizeof b, &n) == BC_FRAG_COMPLETE);
    CHECK(n == sizeof apple_frame && !memcmp(b, apple_frame, n));
    /* Replace even 64/64/22 partitioning by 1/127/22 with the same total. */
    memcpy(b, apple_0, BC_FRAG_HEADER + 1);
    CHECK(bc_frag_push(pool, &sender, b, BC_FRAG_HEADER + 1, 1, b, sizeof b, &n) == BC_FRAG_STORED);
    CHECK(bc_frag_push(pool, &sender, apple_2, sizeof apple_2, 2, b, sizeof b, &n) == BC_FRAG_STORED);
    memcpy(b, apple_1, BC_FRAG_HEADER);
    memcpy(b + BC_FRAG_HEADER, apple_frame + 1, 127);
    CHECK(bc_frag_push(pool, &sender, b, BC_FRAG_HEADER + 127, 3, b, sizeof b, &n) == BC_FRAG_COMPLETE);
    CHECK(n == sizeof apple_frame && !memcmp(b, apple_frame, n));
    CHECK(empty(pool, sizeof *pool));
}

int main(void)
{
    CHECK(sodium_init() >= 0);
    bc_frag_pool_t *pool = calloc(1, sizeof *pool);
    CHECK(pool != NULL);
    test_release_vectors(pool);
    test_bad_inputs(pool);
    test_conflicts(pool);
    test_expiration(pool);
    test_isolation(pool);
    test_sync(pool);
    test_maximum(pool);
    test_in_place_and_uneven(pool);
    CHECK(empty(pool, sizeof *pool));
    free(pool);
    printf("fragment_cases=8 fragment_checks=%u pool_bytes=%zu\n", checks, sizeof *pool);
    return 0;
}

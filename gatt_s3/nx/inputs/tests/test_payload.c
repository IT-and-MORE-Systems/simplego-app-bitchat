// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_payload.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Synthetic vectors from permissionlesstech/bitchat (Unlicense),
 * 92bff979888bafa9c132e4b30db652ee0b82c712, docs/wire-format-test-vectors.json.
 * The minimal announcement is precisely the first 75 bytes of the full one. */
enum { MINIMAL = 75, WITH_NEIGHBORS = 93, WITHOUT_BRIDGE = 97 };
static const uint8_t full[] = {
    0x01, 0x05, 0x61, 0x6c, 0x69, 0x63, 0x65, 0x02, 0x20, 0xa0, 0xa1, 0xa2,
    0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
    0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba,
    0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0x03, 0x20, 0x21, 0x52, 0xf8, 0xd1, 0x9b,
    0x79, 0x1d, 0x24, 0x45, 0x32, 0x42, 0xe1, 0x5f, 0x2e, 0xab, 0x6c, 0xb7,
    0xcf, 0xfa, 0x7b, 0x6a, 0x5e, 0xd3, 0x00, 0x97, 0x96, 0x0e, 0x06, 0x98,
    0x81, 0xdb, 0x12, 0x04, 0x10, 0xaa, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    0x07, 0xbb, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x05, 0x02, 0x80,
    0x03, 0x06, 0x05, 0x75, 0x34, 0x70, 0x72, 0x75,
};
static const uint8_t public_text[] = {
    0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x6d, 0x65, 0x73, 0x68,
};

static unsigned checks;
#define CHECK(test) do { \
    ++checks; \
    if (!(test)) { \
        fprintf(stderr, "payload test failure at line %d\n", __LINE__); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static void expect_bad_announce(const uint8_t *input, size_t len)
{
    bc_announce_t a;
    CHECK(bc_announce_decode(full, sizeof(full), &a));
    CHECK(!bc_announce_decode(input, len, &a));
    CHECK(!a.nickname.data && !a.nickname.len);
    CHECK(!a.noise_public_key.data && !a.signing_public_key.data);
    CHECK(!a.neighbors.data && !a.neighbors.len);
    CHECK(!a.has_capabilities && !a.capabilities);
}

static void expect_no_output(const bc_announce_t *a)
{
    uint8_t out[512], before[512];
    memset(out, 0x5a, sizeof(out));
    memcpy(before, out, sizeof(out));
    size_t written = SIZE_MAX;
    CHECK(!bc_announce_encode(a, out, sizeof(out), &written));
    CHECK(!written && !memcmp(before, out, sizeof(out)));
}

static void golden_vectors(void)
{
    bc_announce_t a;
    size_t n;
    uint8_t out[sizeof(full)];
    CHECK(bc_announce_decode(full, MINIMAL, &a));
    CHECK(a.nickname.data == full + 2 && a.nickname.len == 5);
    CHECK(a.noise_public_key.data == full + 9 && a.noise_public_key.len == 32);
    CHECK(a.signing_public_key.data == full + 43 && a.signing_public_key.len == 32);
    CHECK(!a.has_capabilities && !a.neighbors.len);
    CHECK(bc_announce_encode(&a, out, MINIMAL, &n));
    CHECK(n == MINIMAL && !memcmp(out, full, n));

    CHECK(bc_announce_decode(full, sizeof(full), &a));
    CHECK(a.neighbors.data == full + MINIMAL + 2 && a.neighbors.len == 16);
    CHECK(a.has_capabilities && a.capabilities == 896);
    CHECK(bc_announce_encode(&a, out, WITHOUT_BRIDGE, &n));
    CHECK(n == WITHOUT_BRIDGE && !memcmp(out, full, n));

    /* Android emits capability bits before gossip. */
    memcpy(out, full, MINIMAL);
    memcpy(out + MINIMAL, full + WITH_NEIGHBORS, 4);
    memcpy(out + MINIMAL + 4, full + MINIMAL, 18);
    CHECK(bc_announce_decode(out, WITHOUT_BRIDGE, &a));
    CHECK(a.has_capabilities && a.capabilities == 896);
    CHECK(a.neighbors.len == 16 && !memcmp(a.neighbors.data, full + MINIMAL + 2, 16));

    bc_text_t text;
    CHECK(bc_public_decode(public_text, sizeof(public_text), &text));
    CHECK(text.data == public_text && text.len == 10);
    CHECK(bc_public_encode(&text, out, text.len, &n));
    CHECK(n == text.len && !memcmp(out, public_text, n));
    text.data = out;
    CHECK(bc_public_encode(&text, out + 1, n, &n));
    CHECK(n == text.len && !memcmp(out + 1, public_text, n));
}

static void capabilities(void)
{
    /* Includes the Android IdentityAnnouncementTest extension cases.
     * See docs/PAYLOAD.md for upstream paths and versions. */
    static const struct {
        uint8_t bytes[9], len, canonical;
        uint64_t bits;
    } cases[] = {
        {{0}, 0, 1, 0},
        {{0}, 1, 1, 0},
        {{0x81}, 1, 1, 129},
        {{0, 1}, 2, 2, 256},
        {{0x80, 3}, 2, 2, 896},
        {{1, 0, 0, 0, 0, 0, 0, 0x80, 0x55}, 9, 8, UINT64_C(0x8000000000000001)},
        {{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 8, 8, UINT64_MAX},
    };
    uint8_t input[128], out[128];
    /* Add an unrecognized extension before the required fields. */
    input[0] = 0x7f;
    input[1] = 1;
    input[2] = 0xef;
    memcpy(input + 3, full, MINIMAL);
    input[3 + MINIMAL] = 5;
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        bc_announce_t a;
        size_t n;
        input[4 + MINIMAL] = cases[i].len;
        memcpy(input + 5 + MINIMAL, cases[i].bytes, cases[i].len);
        CHECK(bc_announce_decode(input, 5 + MINIMAL + cases[i].len, &a));
        CHECK(a.has_capabilities && a.capabilities == cases[i].bits);
        CHECK(bc_announce_encode(&a, out, sizeof(out), &n));
        CHECK(n == MINIMAL + 2u + cases[i].canonical);
        CHECK(out[MINIMAL] == 5 && out[MINIMAL + 1] == cases[i].canonical);
        CHECK(!memcmp(out + MINIMAL + 2, cases[i].bytes, cases[i].canonical));
    }
}

static void bad_announcements(void)
{
    bc_announce_t a;
    uint8_t buf[512];
    size_t n = 8;
    expect_bad_announce(NULL, 1);
    expect_bad_announce(full, SIZE_MAX);
    CHECK(!bc_announce_decode(full, MINIMAL, NULL));
    for (size_t i = 0; i < sizeof(full); ++i) {
        if (i != MINIMAL && i != WITH_NEIGHBORS && i != WITHOUT_BRIDGE) {
            expect_bad_announce(full, i);
        }
    }

    /* Remove and duplicate complete fields, including optional ones. */
    const size_t offsets[] = {0, 7, 41, MINIMAL, WITH_NEIGHBORS, WITHOUT_BRIDGE};
    for (size_t i = 0; i < 5; ++i) {
        size_t off = offsets[i], next = offsets[i + 1];
        memcpy(buf, full, sizeof(full));
        memcpy(buf + sizeof(full), full + off, next - off);
        expect_bad_announce(buf, sizeof(full) + next - off);
        if (i < 3) {
            memcpy(buf + off, full + next, sizeof(full) - next);
            expect_bad_announce(buf, sizeof(full) - (next - off));
        }
    }

    /* Key fields with in-bounds but wrong lengths. */
    for (size_t i = 1; i <= 2; ++i) {
        size_t off = offsets[i], next = offsets[i + 1];
        memcpy(buf, full, MINIMAL);
        buf[off + 1] = 31;
        memcpy(buf + next - 1, full + next, MINIMAL - next);
        expect_bad_announce(buf, MINIMAL - 1);
        buf[off + 1] = 33;
        buf[next] = 0;
        memcpy(buf + next + 1, full + next, MINIMAL - next);
        expect_bad_announce(buf, MINIMAL + 1);
    }
    memset(buf, 0, sizeof(buf));
    memcpy(buf, full, WITH_NEIGHBORS);
    buf[MINIMAL + 1] = 0;
    CHECK(bc_announce_decode(buf, MINIMAL + 2, &a) && !a.neighbors.len);
    buf[MINIMAL + 1] = 7;
    expect_bad_announce(buf, MINIMAL + 9);
    buf[MINIMAL + 1] = 88;
    expect_bad_announce(buf, MINIMAL + 90);
    buf[MINIMAL] = 0xff;
    buf[MINIMAL + 1] = 255;
    expect_bad_announce(buf, MINIMAL + 256);
    CHECK(bc_announce_decode(buf, MINIMAL + 257, &a));

    expect_no_output(NULL);
    CHECK(bc_announce_decode(full, MINIMAL, &a));
    CHECK(!bc_announce_encode(&a, buf, sizeof(buf), NULL));
    CHECK(!bc_announce_encode(&a, NULL, sizeof(buf), &n) && !n);
    a.noise_public_key.data = NULL;
    expect_no_output(&a);
    a.noise_public_key.data = full + 9;
    a.signing_public_key.len = SIZE_MAX;
    expect_no_output(&a);
    a.signing_public_key.len = 32;
    a.neighbors = (bc_payload_view_t){NULL, 8};
    expect_no_output(&a);
    a.neighbors = (bc_payload_view_t){full, 79};
    expect_no_output(&a);
    a.neighbors = (bc_payload_view_t){full, SIZE_MAX};
    expect_no_output(&a);
    a.neighbors = (bc_payload_view_t){NULL, 0};
    a.capabilities = 1;
    expect_no_output(&a);

    /* Fail without writing when destination overlaps a later source. */
    memcpy(buf, full, sizeof(full));
    CHECK(bc_announce_decode(buf, sizeof(full), &a));
    CHECK(!bc_announce_encode(&a, buf + 42, sizeof(buf) - 42, &n));
    CHECK(!n && !memcmp(full, buf, sizeof(full)));
}

static void announce_limits(void)
{
    uint8_t input[BC_PAYLOAD_ANNOUNCE_MAX + 1];
    size_t pos = MINIMAL, length_index = 0;
    bc_announce_t a;
    memcpy(input, full, MINIMAL);
    /* Fill to exactly the logical receive cap with complete unknown TLVs. */
    while (pos < BC_PAYLOAD_ANNOUNCE_MAX) {
        size_t remaining = BC_PAYLOAD_ANNOUNCE_MAX - pos;
        CHECK(remaining >= 2);
        size_t len = remaining > 257 ? 255 : remaining - 2;
        input[pos++] = 0xfd;
        length_index = pos;
        input[pos++] = (uint8_t)len;
        memset(input + pos, 0x77, len);
        pos += len;
    }
    CHECK(bc_announce_decode(input, pos, &a));
    ++input[length_index];
    input[pos] = 0;
    expect_bad_announce(input, pos + 1);

    uint8_t nick[256], out[417], neighbors[80];
    memset(nick, 'x', sizeof(nick));
    memset(neighbors, 0x77, sizeof(neighbors));
    a.nickname = (bc_text_t){nick, sizeof(nick)};
    expect_no_output(&a);
    a.nickname.len = 255;
    a.has_capabilities = true;
    a.capabilities = UINT64_MAX;
    a.neighbors = (bc_payload_view_t){neighbors, sizeof(neighbors)};
    size_t n = SIZE_MAX;
    memset(out, 0x66, sizeof(out));
    CHECK(!bc_announce_encode(&a, out, sizeof(out) - 1, &n) && !n);
    for (size_t i = 0; i < sizeof(out); ++i) {
        CHECK(out[i] == 0x66);
    }
    CHECK(bc_announce_encode(&a, out, sizeof(out), &n) && n == sizeof(out));
    CHECK(bc_announce_decode(out, n, &a));
    CHECK(a.nickname.len == 255 && a.neighbors.len == 80 && a.capabilities == UINT64_MAX);
}

static void utf8(void)
{
    static const uint8_t good[] = {
        0x01, 0x7f, 0xc2, 0x80, 0xdf, 0xbf, 0xe0, 0xa0, 0x80,
        0xed, 0x9f, 0xbf, 0xee, 0x80, 0x80, 0xef, 0xbf, 0xbf,
        0xf0, 0x90, 0x80, 0x80, 0xf4, 0x8f, 0xbf, 0xbf,
        'e', 0xcc, 0x81, 0xf0, 0x9f, 0x99, 0x82
    };
    static const struct {
        uint8_t len;
        uint8_t b[4];
    } bad[] = {
        {0, {0}}, {1, {0}}, {3, {'a', 0, 'b'}}, {1, {0x80}}, {1, {0xbf}},
        {2, {0xc0, 0x80}}, {2, {0xc1, 0xbf}}, {1, {0xc2}}, {2, {0xc2, 0xc2}},
        {3, {0xe0, 0x9f, 0xbf}}, {2, {0xe2, 0x80}}, {3, {0xe2, 0x80, 'a'}},
        {3, {0xed, 0xa0, 0x80}}, {3, {0xed, 0xbf, 0xbf}}, {3, {0xf0, 0x90, 0x80}},
        {4, {0xf0, 0x8f, 0xbf, 0xbf}}, {4, {0xf1, 0x80, 0x80, 'a'}},
        {4, {0xf4, 0x90, 0x80, 0x80}}, {4, {0xf5, 0x80, 0x80, 0x80}}, {1, {0xff}}
    };
    uint8_t buf[192];
    bc_text_t t;
    bc_announce_t a;
    size_t n;
    CHECK(bc_public_decode(good, sizeof(good), &t));
    CHECK(bc_public_encode(&t, buf, sizeof(buf), &n));
    CHECK(n == sizeof(good) && !memcmp(buf, good, n));
    CHECK(bc_announce_decode(full, MINIMAL, &a));
    a.nickname = t;
    CHECK(bc_announce_encode(&a, buf, sizeof(buf), &n));
    CHECK(bc_announce_decode(buf, n, &a));
    CHECK(a.nickname.len == sizeof(good) && !memcmp(a.nickname.data, good, sizeof(good)));
    CHECK(bc_announce_decode(full, MINIMAL, &a));
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        size_t k = bad[i].len;
        CHECK(!bc_public_decode(bad[i].b, k, &t));
        CHECK(!t.data && !t.len);
        a.nickname = (bc_text_t){bad[i].b, k};
        buf[0] = 0x55;
        CHECK(!bc_public_encode(&a.nickname, buf, sizeof(buf), &n));
        CHECK(!n && buf[0] == 0x55);
        expect_no_output(&a);
        buf[0] = 1;
        buf[1] = (uint8_t)k;
        memcpy(buf + 2, bad[i].b, k);
        memcpy(buf + 2 + k, full + 7, MINIMAL - 7);
        expect_bad_announce(buf, 2 + k + MINIMAL - 7);
    }
}

static void public_limits(void)
{
    bc_text_t text;
    uint8_t *input = malloc(BC_PAYLOAD_PUBLIC_MAX + 1);
    CHECK(input != NULL);
    memset(input, 'x', BC_PAYLOAD_PUBLIC_MAX + 1);
    CHECK(!bc_public_decode(NULL, 1, &text));
    CHECK(!bc_public_decode(input, 1, NULL));
    CHECK(!bc_public_decode(input, SIZE_MAX, &text));
    CHECK(!bc_public_decode(input, BC_PAYLOAD_PUBLIC_MAX + 1, &text));
    CHECK(bc_public_decode(input, BC_PAYLOAD_PUBLIC_MAX, &text));
    size_t n = SIZE_MAX;
    CHECK(!bc_public_encode(&text, input, text.len - 1, &n) && !n);
    CHECK(!bc_public_encode(&text, input, text.len, NULL));
    CHECK(!bc_public_encode(NULL, input, text.len, &n) && !n);
    CHECK(!bc_public_encode(&text, NULL, text.len, &n) && !n);
    CHECK(bc_public_encode(&text, input, text.len, &n) && n == BC_PAYLOAD_PUBLIC_MAX);
    ++text.len;
    CHECK(!bc_public_encode(&text, input, text.len, &n) && !n);
    free(input);
}

int main(void)
{
    golden_vectors();
    capabilities();
    bad_announcements();
    announce_limits();
    utf8();
    public_limits();
    printf("payload checks passed %u\n", checks);
    return EXIT_SUCCESS;
}

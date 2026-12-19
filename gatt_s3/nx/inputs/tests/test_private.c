// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_private.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Unlicense, permissionlesstech/bitchat release 92bff979888bafa9c132e4b30db652ee0b82c712,
 * docs/wire-format-test-vectors.json lines 37-41, 124-158, 323-328.
 * Four synthetic typed packet examples and the two corresponding body
 * examples. Only public fixtures are included. Never print their bytes. */
static const uint8_t fixture_private_message[] = {
    0x01, 0x00, 0x0c, 0x6d, 0x73, 0x67, 0x2d, 0x76, 0x65, 0x63, 0x2d, 0x30,
    0x30, 0x30, 0x31, 0x01, 0x12, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x66,
    0x72, 0x6f, 0x6d, 0x20, 0x62, 0x69, 0x74, 0x63, 0x68, 0x61, 0x74,
};
static const uint8_t fixture_read_receipt[] = {
    0x02, 0x6d, 0x73, 0x67, 0x2d, 0x76, 0x65, 0x63, 0x2d, 0x30, 0x30, 0x30,
    0x31,
};
static const uint8_t fixture_delivered[] = {
    0x03, 0x6d, 0x73, 0x67, 0x2d, 0x76, 0x65, 0x63, 0x2d, 0x30, 0x30, 0x30,
    0x31,
};
static const uint8_t fixture_authenticated_peer_state[] = {
    0x21, 0x01, 0x01, 0x02, 0x80, 0x03, 0x02, 0x20, 0x21, 0x52, 0xf8, 0xd1,
    0x9b, 0x79, 0x1d, 0x24, 0x45, 0x32, 0x42, 0xe1, 0x5f, 0x2e, 0xab, 0x6c,
    0xb7, 0xcf, 0xfa, 0x7b, 0x6a, 0x5e, 0xd3, 0x00, 0x97, 0x96, 0x0e, 0x06,
    0x98, 0x81, 0xdb, 0x12,
};
static const uint8_t fixture_text[] = {
    0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x66, 0x72, 0x6f, 0x6d, 0x20, 0x62,
    0x69, 0x74, 0x63, 0x68, 0x61, 0x74,
};
static const uint8_t fixture_signing_public[] = {
    0x21, 0x52, 0xf8, 0xd1, 0x9b, 0x79, 0x1d, 0x24, 0x45, 0x32, 0x42, 0xe1,
    0x5f, 0x2e, 0xab, 0x6c, 0xb7, 0xcf, 0xfa, 0x7b, 0x6a, 0x5e, 0xd3, 0x00,
    0x97, 0x96, 0x0e, 0x06, 0x98, 0x81, 0xdb, 0x12,
};

static unsigned checks;
#define CHECK(test) do { ++checks; if (!(test)) { \
    fprintf(stderr, "private check failed at line %d\n", __LINE__); exit(EXIT_FAILURE); \
} } while (0)

static void reject(const uint8_t *src, size_t n)
{
    bc_private_t v = {.type = 255, .text = {src, 1}, .message_id = {src, 1},
                      .capabilities = 1, .signing_public_key = {src, 1}};
    CHECK(!bc_private_decode(src, n, &v));
    CHECK(!v.type && !v.message_id.data && !v.message_id.len && !v.text.data && !v.text.len &&
          !v.signing_public_key.data && !v.signing_public_key.len && !v.capabilities);
}

static void cannot_encode(const bc_private_t *value, size_t cap)
{
    uint8_t out[BC_PRIVATE_MAX], pristine[BC_PRIVATE_MAX];
    size_t written = SIZE_MAX;
    memset(out, 0xee, sizeof out);
    memcpy(pristine, out, sizeof out);
    CHECK(!bc_private_encode(value, out, cap, &written));
    CHECK(written == 0 && !memcmp(out, pristine, sizeof out));
}

static void expected(const bc_private_t *v, const uint8_t *raw, size_t n)
{
    uint8_t out[BC_PRIVATE_MAX + 1];
    size_t written;
    out[n] = 0xfe;
    CHECK(bc_private_encode(v, out, n, &written));
    CHECK(written == n && out[n] == 0xfe && !memcmp(out, raw, n));
}

static void vectors(void)
{
    static const struct {
        const uint8_t *data;
        size_t len;
        uint8_t type;
    } cases[] = {
        {fixture_private_message, sizeof fixture_private_message, BC_PRIVATE_MESSAGE},
        {fixture_read_receipt, sizeof fixture_read_receipt, BC_PRIVATE_READ},
        {fixture_delivered, sizeof fixture_delivered, BC_PRIVATE_DELIVERED},
        {fixture_authenticated_peer_state, sizeof fixture_authenticated_peer_state,
         BC_PRIVATE_PEER_STATE}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        const uint8_t *p = cases[i].data;
        size_t n = cases[i].len;
        bc_private_t v;
        CHECK(bc_private_decode(p, n, &v));
        CHECK(v.type == cases[i].type);
        if (v.type == BC_PRIVATE_PEER_STATE) {
            CHECK(v.capabilities == 896 && !v.text.len && !v.message_id.len);
            CHECK(v.signing_public_key.len == sizeof fixture_signing_public &&
                  !memcmp(v.signing_public_key.data, fixture_signing_public, sizeof fixture_signing_public));
        } else {
            CHECK(v.message_id.len == sizeof fixture_read_receipt - 1 &&
                  !memcmp(v.message_id.data, fixture_read_receipt + 1, v.message_id.len));
            CHECK(!v.capabilities && !v.signing_public_key.data);
            if (v.type == BC_PRIVATE_MESSAGE) {
                CHECK(v.text.len == sizeof fixture_text && !memcmp(v.text.data, fixture_text, v.text.len));
            } else {
                CHECK(!v.text.data && !v.text.len && v.message_id.data == p + 1);
            }
        }
        expected(&v, p, n);
        for (size_t j = 0; j < n; ++j) {
            cannot_encode(&v, j);
            if (v.type == BC_PRIVATE_MESSAGE || v.type == BC_PRIVATE_PEER_STATE || j <= 1) {
                reject(p, j);
            }
        }
    }
}

/* Android 20501fdfe0d56c7705c377d4a263b01d8f38eeeb protocol contracts.
 * ClientRewriteWireContractTest.kt lines 165-174 and 279-280.
 * AuthenticatedPeerStateTest.kt lines 9-21 and 61-66. */
static void android(void)
{
    uint8_t text[] = {1, 0, 2, 'm', '1', 1, 2, 'h', 'i'};
    uint8_t state[40] = {0x21, 1, 1, 2, 0, 1, 2, 32};
    bc_private_t v;
    CHECK(bc_private_decode(text, sizeof text, &v));
    CHECK(v.type == BC_PRIVATE_MESSAGE && v.message_id.len == 2 && v.text.len == 2);
    expected(&v, text, sizeof text);
    reject(text, 5);
    text[6] = 3;
    reject(text, sizeof text);
    for (uint8_t i = 0; i < 32; ++i) state[8 + i] = i;
    CHECK(bc_private_decode(state, sizeof state, &v));
    CHECK(v.type == BC_PRIVATE_PEER_STATE && v.capabilities == 256 &&
          v.signing_public_key.data == state + 8 && v.signing_public_key.len == 32);
    expected(&v, state, sizeof state);
}

static void malformed_text(void)
{
    static const uint8_t valid[] = {1, 0, 1, 'a', 1, 1, 'b'};
    static const uint8_t reversed[] = {1, 1, 1, 'b', 0, 1, 'a'};
    static const uint8_t extended[] = {1, 0, 1, 'a', 2, 0, 1, 'b'};
    static const uint8_t empty_id[] = {1, 0, 0, 1, 1, 'b'};
    static const uint8_t empty_text[] = {1, 0, 1, 'a', 1, 0};
    static const uint8_t invalid_scalars[][4] = {
        {0, 1, 1, 1}, {0xc0, 0x80, 1, 1}, {0xe0, 0x9f, 0xbf, 1},
        {0xed, 0xa0, 0x80, 1}, {0xf4, 0x90, 0x80, 0x80}, {0xf0, 0x90, 0x80, 0x7f}
    };
    bc_private_t v;
    CHECK(bc_private_decode(reversed, sizeof reversed, &v));
    expected(&v, valid, sizeof valid);
    reject(extended, sizeof extended);
    reject(empty_id, sizeof empty_id);
    reject(empty_text, sizeof empty_text);
    uint8_t data[BC_PRIVATE_MAX + 1] = {0};
    memcpy(data, valid, sizeof valid);
    reject(data, sizeof valid + 1);
    reject(data, sizeof data);
    reject(data, SIZE_MAX);
    reject(NULL, sizeof valid);
    CHECK(!bc_private_decode(data, sizeof valid, NULL));
    for (size_t j = 0; j < 256; ++j) {
        data[0] = (uint8_t)j;
        if (j != BC_PRIVATE_MESSAGE) reject(data, sizeof valid);
    }
    data[0] = BC_PRIVATE_MESSAGE;
    for (size_t i = 1; i < sizeof valid; i += 3) {
        memcpy(data + sizeof valid, valid + i, 3);
        reject(data, sizeof valid + 3);
        data[i] = 0xff;
        reject(data, sizeof valid);
        data[i] = valid[i];
        data[i + 1] = 0xff;
        reject(data, sizeof valid);
        data[i + 1] = 1;
    }
    for (size_t i = 0; i < sizeof invalid_scalars / sizeof invalid_scalars[0]; ++i) {
        bc_text_t invalid = {invalid_scalars[i], 4};
        v.text = invalid;
        cannot_encode(&v, BC_PRIVATE_MAX);
        memcpy(data, valid, 6);
        data[5] = 4;
        memcpy(data + 6, invalid.data, 4);
        reject(data, 10);
        data[0] = BC_PRIVATE_READ;
        memcpy(data + 1, invalid.data, 4);
        reject(data, 5);
        data[0] = BC_PRIVATE_DELIVERED;
        reject(data, 5);
    }
}

static void sizes(void)
{
    uint8_t left[256], right[256], out[BC_PRIVATE_MAX + 1];
    memset(left, 'x', sizeof left);
    memset(right, 'y', sizeof right);
    bc_private_t v = {.type = BC_PRIVATE_MESSAGE, .message_id = {left, 255}, .text = {right, 255}};
    bc_private_t d;
    size_t n;
    /* A 4-byte character ends at the final permitted byte. */
    memcpy(right + 251, (const uint8_t[]){0xf0,0x90,0x80,0x80}, 4);
    CHECK(bc_private_encode(&v, out, sizeof out, &n));
    CHECK(n == BC_PRIVATE_MAX && n == 515 && out[2] == 255 && out[259] == 255);
    CHECK(bc_private_decode(out, n, &d) && d.text.len == 255 && d.message_id.len == 255);
    CHECK(!memcmp(d.text.data, right, 255) && !memcmp(d.message_id.data, left, 255));
    CHECK(!bc_private_encode(&d, out, sizeof out, &n) && !n);
    cannot_encode(&v, BC_PRIVATE_MAX - 1);
    v.text.len = 256;
    cannot_encode(&v, sizeof out);
    v.text.len = 254;
    cannot_encode(&v, sizeof out);
    v.text.len = 255;
    v.message_id.len = SIZE_MAX;
    cannot_encode(&v, sizeof out);
    v.message_id.len = 256;
    cannot_encode(&v, sizeof out);
    v.message_id.len = 255;
    v.type = BC_PRIVATE_DELIVERED;
    cannot_encode(&v, sizeof out);
    v.text = (bc_text_t){0};
    for (size_t j = 1; j <= 255; ++j) {
        v.message_id.len = j;
        CHECK(bc_private_encode(&v, out, sizeof out, &n) && n == j + 1);
        CHECK(bc_private_decode(out, n, &d) && d.type == BC_PRIVATE_DELIVERED &&
              d.message_id.len == j && !memcmp(d.message_id.data, left, j));
        out[0] = BC_PRIVATE_READ;
        CHECK(bc_private_decode(out, n, &d) && d.type == BC_PRIVATE_READ &&
              d.message_id.len == j && !memcmp(d.message_id.data, left, j));
    }
    out[256] = 'z';
    reject(out, 257);
    v.message_id.len = 0;
    cannot_encode(&v, sizeof out);
    v.message_id = (bc_text_t){NULL, 4};
    cannot_encode(&v, sizeof out);
    v.message_id = (bc_text_t){left, 4};
    v.capabilities = 1;
    cannot_encode(&v, sizeof out);
    v.capabilities = 0;
    v.type = 0x10;
    cannot_encode(&v, sizeof out);
    cannot_encode(NULL, sizeof out);
    CHECK(!bc_private_encode(&v, NULL, 0, &n) && !n);
    CHECK(!bc_private_encode(&v, out, 0, NULL));
}

static void peer_state(void)
{
    bc_private_t v = {.type = BC_PRIVATE_PEER_STATE,
                      .signing_public_key = {fixture_signing_public, sizeof fixture_signing_public}};
    bc_private_t d;
    uint8_t out[BC_PRIVATE_MAX + 1], data[BC_PRIVATE_MAX + 1];
    size_t n;
    for (unsigned bit = 0; bit <= 64; ++bit) {
        v.capabilities = bit ? UINT64_C(1) << (bit - 1) : 0;
        size_t width = bit ? (bit + 7) / 8 : 1;
        CHECK(bc_private_encode(&v, out, sizeof out, &n));
        CHECK(out[3] == width && n == 38 + width);
        CHECK(bc_private_decode(out, n, &d));
        CHECK(d.capabilities == v.capabilities && d.signing_public_key.len == 32);
        expected(&d, out, n);
    }
    v.capabilities = UINT64_MAX;
    CHECK(bc_private_encode(&v, out, sizeof out, &n));
    CHECK(bc_private_decode(out, n, &d) && d.capabilities == UINT64_MAX);
    v.capabilities = 0;
    CHECK(bc_private_encode(&v, out, sizeof out, &n) && n == 39);
    CHECK(out[3] == 1 && out[4] == 0);
    data[0] = BC_PRIVATE_PEER_STATE;
    data[1] = 1;
    /* Unknown extension, reversed order, explicit zero capability bits. */
    data[2] = 0xfe;
    data[3] = 0;
    memcpy(data + 4, out + 5, 34);
    memcpy(data + 38, out + 2, 3);
    CHECK(bc_private_decode(data, 41, &d));
    expected(&d, out, n);
    reject(data, 38);
    data[3] = 255;
    reject(data, 41);
    memcpy(data, out, n);
    data[1] = 2;
    reject(data, n);
    data[1] = 1;
    data[6] = 31;
    reject(data, n - 1);
    data[6] = 33;
    data[n] = 0;
    reject(data, n + 1);
    memcpy(data, out, n);
    memcpy(data + n, out + 2, 3);
    reject(data, n + 3);
    memcpy(data + n, out + 5, 34);
    reject(data, n + 34);
    reject(data, n + 1);
    for (size_t size = 0; size <= 9; ++size) {
        if (size == 1) continue;
        data[3] = (uint8_t)size;
        memset(data + 4, 0, size);
        if (size == 9) data[12] = 1;
        memcpy(data + 4 + size, out + 5, 34);
        reject(data, 38 + size);
    }
    v.signing_public_key.len = 31;
    cannot_encode(&v, sizeof out);
    v.signing_public_key.len = 32;
    v.text = (bc_text_t){out, 1};
    cannot_encode(&v, sizeof out);
}

int main(void)
{
    vectors();
    android();
    malformed_text();
    sizes();
    peer_state();
    printf("private: %u checks, 4 Apple and 2 Android examples, 255 receipt lengths, 65 zero or single-bit masks\n", checks);
    return 0;
}

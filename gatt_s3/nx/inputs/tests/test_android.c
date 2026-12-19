// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Synthetic protocol examples checked against permissionlesstech/bitchat-android,
 * commit 20501fdfe0d56c7705c377d4a263b01d8f38eeeb. Contract paths below
 * are relative to app/src/test/kotlin/com/bitchat/android/contracts/.
 * These tests only check framing. No fixture represents a real identity.
 */
#include "bc_wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks;

#define CHECK(expr) do {                                                   \
    ++checks;                                                              \
    if (!(expr)) {                                                         \
        fprintf(stderr, "android failed check=%u line=%d\n", checks, __LINE__); \
        return false;                                                      \
    }                                                                      \
} while (0)

static bool canonical(bc_wire_work_t *work, const bc_packet_t *p,
                      const uint8_t *raw, size_t n)
{
    uint8_t encoded[128];
    size_t written = 0;
    bc_decoded_t d;
    CHECK(n <= sizeof encoded);
    CHECK(!bc_encode(p, false, encoded, n - 1, &written));
    CHECK(bc_encode(p, false, encoded, n, &written));
    CHECK(written == n && memcmp(encoded, raw, n) == 0);
    for (size_t i = 0; i < n; ++i) {
        CHECK(!bc_decode(work, raw, i, &d));
    }
    CHECK(bc_decode(work, raw, n, &d));
    const bc_packet_t *q = &d.packet;
    CHECK(q->version == p->version && q->type == p->type && q->ttl == p->ttl);
    CHECK(q->timestamp == p->timestamp && !q->compressed && !q->rsr);
    CHECK(q->sender && memcmp(q->sender, p->sender, 8) == 0);
    CHECK(q->route_count == p->route_count);
    CHECK((q->route == NULL) == (p->route == NULL));
    CHECK((q->recipient == NULL) == (p->recipient == NULL));
    CHECK((q->signature == NULL) == (p->signature == NULL));
    if (p->recipient) CHECK(memcmp(q->recipient, p->recipient, 8) == 0);
    if (p->route) CHECK(memcmp(q->route, p->route, 8u * p->route_count) == 0);
    if (p->signature) CHECK(memcmp(q->signature, p->signature, 64) == 0);
    CHECK(q->wire_len == p->wire_len && q->wire_payload != NULL);
    CHECK(memcmp(q->wire_payload, p->wire_payload, p->wire_len) == 0);
    CHECK(d.padding == 0 && d.len == p->wire_len && d.data != NULL);
    CHECK(memcmp(d.data, p->wire_payload, d.len) == 0);
    return true;
}

static bool canonical_frames(bc_wire_work_t *work)
{
    /* ClientRewriteWireContractTest.kt lines 34-53. */
    const uint8_t v1[] = {
        1, 2, 7, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 3,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0xaa, 0xbb, 0xcc
    };
    const bc_packet_t public_packet = {
        .version = 1, .type = BC_PUBLIC, .ttl = 7,
        .timestamp = UINT64_C(0x0102030405060708),
        .sender = (const uint8_t[]){0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17},
        .wire_payload = (const uint8_t[]){0xaa, 0xbb, 0xcc}, .wire_len = 3
    };
    CHECK(canonical(work, &public_packet, v1, sizeof v1));

    /* ClientRewriteWireContractTest.kt lines 56-86. The signature is a stub. */
    uint8_t v2[115] = {
        2, 0x11, 5, 0, 0, 0, 0, 0, 0, 0, 42, 0x0b, 0, 0, 0, 2,
        1, 2, 3, 4, 5, 6, 7, 8,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 2,
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0xde, 0xad
    };
    uint8_t signature[64];
    memset(signature, 0x5a, sizeof signature);
    memset(v2 + 51, 0x5a, sizeof signature);
    const bc_packet_t routed = {
        .version = 2, .type = 0x11, .ttl = 5, .timestamp = 42,
        .sender = (const uint8_t[]){1, 2, 3, 4, 5, 6, 7, 8},
        .recipient = (const uint8_t[]){0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18},
        .route_count = 2,
        .route = (const uint8_t[]){0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
                                   0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38},
        .wire_payload = (const uint8_t[]){0xde, 0xad}, .wire_len = 2,
        .signature = signature
    };
    CHECK(canonical(work, &routed, v2, sizeof v2));
    return true;
}

static bool all_zero(const uint8_t *bytes, size_t n)
{
    if (!bytes) return false;
    for (size_t i = 0; i < n; ++i) {
        if (bytes[i] != 0) return false;
    }
    return true;
}

static bool compressed_limits(bc_wire_work_t *work)
{
    /* PacketPayloadLimitsWireContractTest.kt lines 23-36 and 81-86. */
    uint8_t announce[] = {
        1, 1, 7, 1, 2, 3, 4, 5, 6, 7, 8, 4, 0, 22,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x10, 0,
        0xed, 0xc1, 0x01, 0x0d, 0, 0, 0, 0xc2, 0xa0, 0xf7,
        0x4f, 0x6d, 0x0f, 0x07, 0x14, 0, 0, 0, 0xf0, 0x6e
    };
    bc_decoded_t d;
    CHECK(bc_decode(work, announce, sizeof announce, &d));
    CHECK(d.packet.type == BC_ANNOUNCE && d.packet.compressed && d.padding == 0);
    CHECK(d.len == 4096 && all_zero(d.data, d.len));
    CHECK(d.packet.wire_len == 22 && d.packet.wire_payload == announce + 22);
    uint8_t encoded[sizeof announce];
    size_t written = 0;
    CHECK(bc_encode(&d.packet, false, encoded, sizeof encoded, &written));
    CHECK(written == sizeof announce && memcmp(encoded, announce, written) == 0);
    announce[23] = 1;
    announce[42] = 0x70;
    announce[43] = 0x6f;
    CHECK(!bc_decode(work, announce, sizeof announce, &d));

    /* PacketPayloadLimitsWireContractTest.kt lines 38-61 and 88-100.
     * Android accepts the 128 KiB message and the 128 KiB + 1 file.
     * SimpleGo applies its 16 KiB local cap to all three cases. */
    uint8_t large[171] = {
        2, 2, 7, 1, 2, 3, 4, 5, 6, 7, 8, 4, 0, 0, 0, 0x93,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0, 2, 0, 0,
        0xed, 0xc1, 0x31, 1, 0, 0, 0, 0xc2, 0xa0, 0xf5, 0x4f, 0xed,
        0x61, 0x0d, 0xa0, [170] = 0x6e
    };
    CHECK(!bc_decode(work, large, sizeof large, &d));
    large[27] = 1;
    large[40] = 0x63;
    large[41] = 0x0c;
    CHECK(!bc_decode(work, large, sizeof large, &d));
    large[1] = 0x22;
    CHECK(!bc_decode(work, large, sizeof large, &d));

    /* PacketPayloadLimitsWireContractTest.kt lines 63-75 and 102-105. */
    const uint8_t ratio[] = {
        2, 0x22, 7, 1, 2, 3, 4, 5, 6, 7, 8, 4, 0, 0, 0, 6,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0, 0, 8, 0x11, 3, 0
    };
    CHECK(!bc_decode(work, ratio, sizeof ratio, &d));

    /* Local fixtures: raw DEFLATE of 16384 and 16385 zero bytes (zlib, -15). */
    uint8_t local[61] = {
        2, 2, 7, 1, 2, 3, 4, 5, 6, 7, 8, 4, 0, 0, 0, 37,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0, 0, 0x40, 0,
        0xed, 0xc1, 0x31, 1, 0, 0, 0, 0xc2, 0xa0, 0xf5, 0x4f, 0x6d,
        0x0c, 0x1f, 0xa0, [58] = 0x80, 0xb7, 1
    };
    CHECK(bc_decode(work, local, sizeof local, &d));
    CHECK(d.len == 16384 && all_zero(d.data, d.len));
    local[27] = 1;
    local[59] = 0xbb;
    CHECK(!bc_decode(work, local, sizeof local, &d));
    return true;
}

static bool deflate_boundaries(bc_wire_work_t *work)
{
    /* app/src/test/java/com/bitchat/android/protocol/BinaryProtocolTest.kt
     * lines 1200-1210. The raw stream with a zlib-looking prefix is from
     * Android. This v2 envelope and subsequent mutations are local. */
    uint8_t raw[65] = {
        2, 2, 7, 1, 2, 3, 4, 5, 6, 7, 8, 4, 0, 0, 0, 40,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0, 0, 0, 29,
        0x08, 0x1d, 0, 0xe2, 0xff, [62] = 3, 0
    };
    for (uint8_t i = 0; i < 29; ++i) raw[33 + i] = (uint8_t)(i + 1);
    bc_decoded_t d;
    CHECK(bc_decode(work, raw, 64, &d));
    CHECK(d.len == 29 && d.data && memcmp(d.data, raw + 33, d.len) == 0);
    raw[27] = 28;
    CHECK(!bc_decode(work, raw, 64, &d));
    raw[27] = 30;
    CHECK(!bc_decode(work, raw, 64, &d));
    raw[27] = 29;
    raw[15] = 39;
    CHECK(!bc_decode(work, raw, 63, &d));
    raw[15] = 41;
    CHECK(!bc_decode(work, raw, 65, &d));

    /* Same file lines 1187-1198 accepts zlib on Android. SimpleGo only
     * accepts raw DEFLATE. Local zlib stream of the same 29-byte payload. */
    const uint8_t wrapped[] = {
        0x78, 0x9c, 0x63, 0x64, 0x62, 0x66, 0x61, 0x65, 0x63, 0xe7,
        0xe0, 0xe4, 0xe2, 0xe6, 0xe1, 0xe5, 0xe3, 0x17, 0x10, 0x14,
        0x12, 0x16, 0x11, 0x15, 0x13, 0x97, 0x90, 0x94, 0x92, 0x96,
        0x91, 0x05, 0, 0x11, 0xac, 1, 0xb4
    };
    memcpy(raw + 28, wrapped, sizeof wrapped);
    CHECK(!bc_decode(work, raw, sizeof raw, &d));
    return true;
}

int main(void)
{
    bc_wire_work_t *work = calloc(1, sizeof *work);
    if (!work) return EXIT_FAILURE;
    const bool ok = canonical_frames(work) && compressed_limits(work) &&
                    deflate_boundaries(work);
    bc_wire_clear(work);
    free(work);
    if (!ok) return EXIT_FAILURE;
    printf("android passed checks=%u\n", checks);
    return EXIT_SUCCESS;
}

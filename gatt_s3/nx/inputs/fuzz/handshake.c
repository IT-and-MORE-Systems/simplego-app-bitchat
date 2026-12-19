// SPDX-License-Identifier: AGPL-3.0-only
/* Host-only stateful Noise XX fuzzer. Input bytes describe mutations and a
 * public test domain. They never contain captured traffic or secret keys. */
#if !defined(BC_NOISE_TEST) || defined(ESP_PLATFORM)
#error "Host-only Noise test target requires BC_NOISE_TEST"
#endif

#include "bc_crypto.h"
#include "bc_noise.h"
#include "bc_primitives.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(x) do { if (!(x)) { \
    fprintf(stderr, "Noise invariant failed line=%d\n", __LINE__); \
    exit(EXIT_FAILURE); \
} } while (0)

enum mutation {
    CONTROL, RAW_BYTES, FLIP, SHORTEN, EXTEND, ZEROES, LAST_BYTE,
    OVERSIZE, FIRST_BYTE, CUT_ONE, MUTATIONS
};

static bool cleared(const void *p, size_t n)
{
    const uint8_t *bytes = p;
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= bytes[i];
    return acc == 0;
}

/* Different deterministic test domains for the two roles and key purposes.
 * The derived scalars exist only for the lifetime of a single test. */
static void begin(bc_noise_t *s, bool initiator, const uint8_t *data, size_t n)
{
    uint8_t label[64] = "SimpleGo host Noise mutation test";
    uint8_t sk[32], ephemeral[32];
    label[34] = initiator ? 1 : 2;
    if (n) memcpy(label + 36, data, n < 28 ? n : 28);
    label[35] = 1;
    REQUIRE(bc_sha256(label, sizeof label, sk));
    label[35] = 2;
    REQUIRE(bc_sha256(label, sizeof label, ephemeral));
    bool ok = bc_noise_init_test(s, initiator, sk, ephemeral, NULL, 0);
    sodium_memzero(sk, sizeof sk);
    sodium_memzero(ephemeral, sizeof ephemeral);
    REQUIRE(ok && !bc_noise_ready(s));
}

/* The allocation ends at the tested input boundary for ASan. */
static uint8_t *change(const uint8_t *src, size_t *n, unsigned op,
                       const uint8_t *data, size_t size)
{
    size_t orig = *n;
    uint8_t selector = size ? data[0] : 0;
    switch (op) {
    case RAW_BYTES: *n = size; break;
    case SHORTEN: *n = selector % orig; break;
    case EXTEND: *n = orig + 1u + selector; break;
    case OVERSIZE: *n = BC_NOISE_CIPHER_MAX + 1u; break;
    case CUT_ONE: --*n; break;
    default: break;
    }
    if (!*n) return NULL;
    uint8_t *buf = malloc(*n);
    REQUIRE(buf);
    if (op == RAW_BYTES) {
        memcpy(buf, data, *n);
    } else if (op == ZEROES) {
        memset(buf, 0, *n);
    } else {
        memcpy(buf, src, *n < orig ? *n : orig);
        if (*n > orig) memset(buf + orig, selector, *n - orig);
        uint8_t bit = (uint8_t)(1u << (size > 1 ? data[1] & 7u : 0u));
        if (op == FLIP) buf[selector % orig] ^= bit;
        if (op == LAST_BYTE) buf[orig - 1] ^= bit;
        if (op == FIRST_BYTE) buf[selector % 4u] ^= bit;
    }
    return buf;
}

static void dispose(uint8_t *buf, size_t len)
{
    if (buf) sodium_memzero(buf, len);
    free(buf);
}

/* Check successful authentication, then the duplicate with no state change. */
static void accept_once(bc_noise_t *rx, const uint8_t *frame, size_t n,
                        const uint8_t *plain, size_t len)
{
    uint8_t out[64] = {0};
    size_t m = 0;
    REQUIRE(bc_noise_open(rx, frame, n, out, sizeof out, &m));
    REQUIRE(m == len && sodium_memcmp(plain, out, m) == 0);
    sodium_memzero(out, sizeof out);
    uint64_t before[BC_NOISE_WINDOW / 64u];
    memcpy(before, rx->state.transport.seen, sizeof before);
    uint32_t highest = rx->state.transport.highest;
    REQUIRE(!bc_noise_open(rx, frame, n, out, sizeof out, &m));
    REQUIRE(m == 0 && cleared(out, sizeof out) && bc_noise_ready(rx));
    REQUIRE(highest == rx->state.transport.highest);
    REQUIRE(sodium_memcmp(before, rx->state.transport.seen, sizeof before) == 0);
}

/* Return true if the selected ciphertext was rejected. Verify that even a
 * bogus large explicit nonce cannot desynchronize the receiver. */
static bool transport(bc_noise_t *tx, bc_noise_t *rx, unsigned op,
                      const uint8_t *data, size_t size)
{
    uint8_t plain[64] = {0}, out[64] = {0};
    uint8_t frames[3][64 + BC_NOISE_OVERHEAD];
    size_t len = size ? (size_t)(data[0] & 63u) + 1u : 1u;
    if (size) memcpy(plain, data, len < size ? len : size);
    size_t n = 0;
    for (size_t i = 0; i < 3; ++i) {
        REQUIRE(bc_noise_seal(tx, plain, len, frames[i], sizeof frames[i], &n));
        REQUIRE(n == len + BC_NOISE_OVERHEAD);
    }
    /* Leave a replay-window gap for nonce 1. */
    accept_once(rx, frames[2], n, plain, len);
    uint64_t before[BC_NOISE_WINDOW / 64u];
    memcpy(before, rx->state.transport.seen, sizeof before);
    uint32_t highest = rx->state.transport.highest;
    size_t changed = n, written = SIZE_MAX;
    uint8_t *input = change(frames[1], &changed, op, data, size);
    bool ok = bc_noise_open(rx, input, changed, out, sizeof out, &written);
    if (ok) {
        REQUIRE(op == CONTROL || op == RAW_BYTES);
        REQUIRE(written <= sizeof out);
        if (op == CONTROL) REQUIRE(written == len && sodium_memcmp(out, plain, len) == 0);
        sodium_memzero(out, sizeof out);
        REQUIRE(!bc_noise_open(rx, input, changed, out, sizeof out, &written));
        REQUIRE(!written && cleared(out, sizeof out));
    } else {
        REQUIRE(op != CONTROL && !written && cleared(out, sizeof out));
        REQUIRE(highest == rx->state.transport.highest);
        REQUIRE(sodium_memcmp(before, rx->state.transport.seen, sizeof before) == 0);
        accept_once(rx, frames[1], n, plain, len);
    }
    dispose(input, changed);
    if (!ok || op == CONTROL) accept_once(rx, frames[0], n, plain, len);
    REQUIRE(bc_noise_ready(rx));
    sodium_memzero(plain, sizeof plain);
    sodium_memzero(out, sizeof out);
    sodium_memzero(frames, sizeof frames);
    return !ok;
}

/* Byte 0 selects XX flight 1, 2, 3 or transport. Bit 2 reverses transport.
 * Byte 1 selects a mutation. Remaining bytes are controls or raw input.
 * A rejection includes a later failure triggered by a tampered first flight. */
bool bc_fuzz_noise_case(const uint8_t *input, size_t size)
{
    REQUIRE(sodium_init() >= 0);
    unsigned selector = size ? input[0] : 0;
    unsigned lane = selector & 3u;
    unsigned op = size >= 2 ? input[1] % MUTATIONS : CONTROL;
    const uint8_t *data = size > 2 ? input + 2 : NULL;
    size_t len = size > 2 ? size - 2 : 0;
    if (len > BC_NOISE_CIPHER_MAX + 1u) len = BC_NOISE_CIPHER_MAX + 1u;

    bc_noise_t a = {0}, b = {0};
    begin(&a, true, data, len);
    begin(&b, false, data, len);
    uint8_t frame[BC_XX_TWO];
    const size_t lengths[] = {BC_XX_ONE, BC_XX_TWO, BC_XX_THREE};
    bool rejected = false;
    for (unsigned i = 0; i < 3; ++i) {
        bc_noise_t *tx = i == 1 ? &b : &a;
        bc_noise_t *rx = i == 1 ? &a : &b;
        size_t n = SIZE_MAX, written = SIZE_MAX;
        if (!bc_noise_write(tx, NULL, 0, frame, sizeof frame, &n)) {
            /* Some implementations detect small-order points on first DH. */
            REQUIRE(i == 1 && lane == 0 && op != CONTROL);
            REQUIRE(!n && cleared(tx, sizeof *tx));
            rejected = true;
            break;
        }
        REQUIRE(n == lengths[i]);
        REQUIRE(bc_noise_ready(tx) == (i == 2));
        unsigned which = lane == i ? op : CONTROL;
        uint8_t *part = change(frame, &n, which, data, len);
        bool ok = bc_noise_read(rx, part, n, NULL, 0, &written);
        dispose(part, n);
        REQUIRE(!written);
        if (!ok) {
            REQUIRE(op != CONTROL && lane <= i && cleared(rx, sizeof *rx));
            rejected = true;
            break;
        }
        REQUIRE(bc_noise_ready(rx) == (i == 2));
        if (which != CONTROL) {
            REQUIRE(n == lengths[i]);
            if (i > 0) REQUIRE(which == RAW_BYTES);
        }
    }
    if (!rejected) {
        REQUIRE(bc_noise_ready(&a) && bc_noise_ready(&b));
        REQUIRE(sodium_memcmp(a.hash, b.hash, sizeof a.hash) == 0);
        REQUIRE(lane == 3 || op == CONTROL || op == RAW_BYTES);
        if (lane == 3) {
            rejected = (selector & 4u) ? transport(&b, &a, op, data, len)
                                       : transport(&a, &b, op, data, len);
        }
    }
    bc_noise_clear(&a);
    bc_noise_clear(&b);
    sodium_memzero(frame, sizeof frame);
    REQUIRE(cleared(&a, sizeof a) && cleared(&b, sizeof b));
    return rejected;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)bc_fuzz_noise_case(data, size);
    return 0;
}

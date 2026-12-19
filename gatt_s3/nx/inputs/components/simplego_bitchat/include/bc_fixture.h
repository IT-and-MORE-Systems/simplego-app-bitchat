// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
enum { NX_PUBLIC = 960, NX_PRIVATE = 240, NX_TEST_CAP = 180 };
/* Deterministic test text only. Never used for keys, IDs or protocol entropy. */
static inline bool nx_fixture(char *output, const void *input, size_t n)
{
    const uint8_t *src = input;
    static const char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    uint32_t x = 0x623bf1a7u;
    unsigned diff = 0;
    for (size_t i = 0; i < n; ++i) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        char c = alphabet[x % 62];
        if (output) output[i] = c;
        if (src) diff |= src[i] ^ (unsigned char)c;
    }
    if (output) output[n] = 0;
    return !diff;
}

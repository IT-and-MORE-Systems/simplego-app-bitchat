// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_PRIMITIVES_H
#define SIMPLEGO_BC_PRIMITIVES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Internal primitives. Initialize libsodium and, on ESP, PSA Crypto first.
 * Fixed-size inputs and outputs must have the stated capacity. Inputs may
 * alias one another. Output spans, including written, must be independent.
 * Wipe all caller-owned secrets with sodium_memzero after use. */
#define BC_PRIMITIVE_MAX 16384u
#define BC_AEAD_TAG 16u

/* Empty input may be NULL. All input lengths are capped at BC_PRIMITIVE_MAX.
 * Fixed-size outputs are erased on failure if supplied and non-overlapping. */
bool bc_sha256(const uint8_t *in, size_t len, uint8_t out[32]);
bool bc_hmac256(const uint8_t key[32], const uint8_t *in, size_t len, uint8_t out[32]);
bool bc_random32(uint8_t out[32]);
bool bc_x_public(const uint8_t sk[32], uint8_t pk[32]);
bool bc_x_shared(const uint8_t sk[32], const uint8_t pk[32], uint8_t shared[32]);

/* IETF ChaCha20-Poly1305. The owner constructs the 12-byte nonce and must
 * never reuse it with the same sending key. The sealed form includes the
 * 16-byte tag and may not exceed BC_PRIMITIVE_MAX. For empty input or AD the
 * corresponding pointer may be NULL. out and written are always required.
 * Errors set *written to zero and erase any output touched by the primitive. */
bool bc_aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t len,
                  uint8_t *out, size_t cap, size_t *written);
bool bc_aead_open(const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t len,
                  uint8_t *out, size_t cap, size_t *written);
#endif

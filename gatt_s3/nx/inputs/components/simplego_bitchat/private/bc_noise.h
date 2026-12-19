// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_NOISE_H
#define SIMPLEGO_BC_NOISE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BC_XX_ONE 32u
#define BC_XX_TWO 96u
#define BC_XX_THREE 64u
#define BC_NOISE_OVERHEAD 20u
#define BC_NOISE_WINDOW 1024u
#define BC_NOISE_CIPHER_MAX 16384u
#define BC_NOISE_PLAIN_MAX (BC_NOISE_CIPHER_MAX - BC_NOISE_OVERHEAD)

typedef enum {
    BC_XX_OFF, BC_XX_WRITE1, BC_XX_READ1, BC_XX_WRITE2,
    BC_XX_READ2, BC_XX_WRITE3, BC_XX_READ3, BC_XX_ESTABLISHED
} bc_xx_phase_t;

typedef struct {
    uint8_t chaining[32], key[32], local[32], ephemeral[32], remote_e[32], expected[32];
    uint32_t nonce;
    bool keyed, pinned;
} bc_handshake_t;

typedef struct {
    uint8_t send[32], receive[32];
    uint32_t next, highest;
    uint64_t seen[BC_NOISE_WINDOW / 64u];
} bc_transport_t;

/* A single worker owns this noncopyable state. Never persist or snapshot it.
 * Retaining two copies of a sending state would allow nonce reuse. */
typedef struct {
    bc_xx_phase_t phase;
    bool initiator;
    uint8_t hash[32], remote[32];
    union {
        bc_handshake_t hs;
        bc_transport_t transport;
    } state;
} bc_noise_t;

/* The caller supplies and immediately wipes its original X25519 private key.
 * expected is the full remote X25519 public key from the candidate binding.
 * Begin only on a fresh object. Init clears any previous state. */
bool bc_noise_init(bc_noise_t *s, bool initiator, const uint8_t sk[32],
                   const uint8_t expected[32]);
#if defined(BC_NOISE_TEST) && !defined(ESP_PLATFORM)
/* Interop vectors only. This entry point is absent from the firmware. */
bool bc_noise_init_test(bc_noise_t *s, bool initiator, const uint8_t sk[32],
                        const uint8_t eph[32], const uint8_t *prologue, size_t len);
#endif
/* All input/output spans and state must be disjoint. Live XX uses empty
 * payloads. NULL with zero capacity is allowed for empty output on read.
 * Processing a malformed expected handshake flight destroys that candidate. */
bool bc_noise_write(bc_noise_t *s, const uint8_t *payload, size_t len,
                    uint8_t *out, size_t cap, size_t *written);
bool bc_noise_read(bc_noise_t *s, const uint8_t *frame, size_t len,
                   uint8_t *out, size_t cap, size_t *written);
bool bc_noise_ready(const bc_noise_t *s);
/* Four-byte explicit nonce, ciphertext, 16-byte authenticator. Plaintext
 * output is caller-owned and must be erased after use. */
bool bc_noise_seal(bc_noise_t *s, const uint8_t *in, size_t len,
                   uint8_t *out, size_t cap, size_t *written);
bool bc_noise_open(bc_noise_t *s, const uint8_t *in, size_t len,
                   uint8_t *out, size_t cap, size_t *written);
void bc_noise_clear(bc_noise_t *s);
#endif

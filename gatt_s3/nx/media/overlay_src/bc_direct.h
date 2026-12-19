// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_DIRECT_H
#define SIMPLEGO_BC_DIRECT_H
#include "bc_mesh.h"
#include "bc_noise.h"
#include "bc_private.h"

#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#define BC_SESSION_COUNT CONFIG_SGBC_SESSIONS
#endif
#ifndef BC_SESSION_COUNT
#define BC_SESSION_COUNT 8u
#endif
#define BC_HANDSHAKE 0x10u
#define BC_ENCRYPTED 0x11u
#define BC_DIRECT_FRAME 768u
#define BC_SESSION_AGE_MS 86400000u
#define BC_RENEW_MS 3600000u
#define BC_RENEW_SENDS 10000u
#define BC_XX_WAIT2_MS 10000u
#define BC_XX_WAIT3_MS 20000u

typedef struct {
    uint8_t bytes[BC_DIRECT_FRAME];
    size_t len;
} bc_direct_frame_t;

typedef struct {
    uint64_t start;
    unsigned count;
} bc_rate_t;

typedef struct {
    /* The previous transport remains active during a fresh XX exchange.
     * Promotion switches banks, never copying an active sending state. */
    bc_noise_t bank[2];
    unsigned active;
    bool used, peer_state;
    uint64_t generation, born, started, media_caps;
    uint8_t fingerprint[32], signing[32];
    bc_rate_t messages;
} bc_session_t;

typedef struct {
    uint64_t inputs, drops, partial, repeated, crossed, completed;
    uint64_t expired, timed_out, rate_limited, full, proof_mismatch;
    uint64_t sent, opened;
} bc_direct_counts_t;

typedef struct {
    uint64_t at, stamp;
    uint8_t sender[8], stream[8];
} bc_direct_stream_t;

/* Brokered internal memory. A single worker owns this entire object. No
 * external references into a bank survive promotion, expiry or reset. */
typedef struct {
    struct pm_host *media;
    bc_session_t slots[BC_SESSION_COUNT];
    uint8_t local[32], signing[32], fingerprint[32];
    uint64_t now, serial;
    bool initialized;
    bc_rate_t handshakes, messages;
    bc_rate_t per_peer[BC_PEERS], ingress[32], global_ingress;
    bc_direct_counts_t counts;
} bc_direct_t;

/* Zero-initialize this cache before first use and clear it on stop. Keep in PSRAM
 * or within the caller's separate worker context. */
typedef struct {
    bc_direct_stream_t streams[32];
    size_t next;
} bc_direct_cache_t;

typedef enum {
    BC_DIRECT_DROP, BC_DIRECT_PART, BC_DIRECT_REPEAT, BC_DIRECT_KEEP_INITIATOR,
    BC_DIRECT_REPLY, BC_DIRECT_READY, BC_DIRECT_STATE, BC_DIRECT_TEXT,
    BC_DIRECT_DELIVERED, BC_DIRECT_READ, BC_DIRECT_MEDIA
} bc_direct_result_t;

/* Always consume response first, then proof. Zero length means absent.
 * item borrows plaintext. Do not copy this object. Wipe it on every exit. */
typedef struct {
    bc_direct_frame_t response, proof;
    uint64_t generation;
    uint8_t fingerprint[32];
    bc_private_t item;
    uint8_t plaintext[BC_PRIVATE_MAX];
} bc_direct_event_t;

/* Public identity inputs only. The caller initializes the crypto provider.
 * SHA-256 of the full static X25519 public key is the OOB fingerprint. */
bool bc_direct_init(bc_direct_t *db, const uint8_t local[32], const uint8_t signing[32]);
bool bc_fingerprint(const uint8_t x25519_public[32], uint8_t out[32]);
/* Compares the independent full Noise fingerprint only. Ed25519 key proof
 * is a distinct, generation-scoped result. Neither function changes trust. */
bool bc_direct_matches(const bc_direct_t *db, const uint8_t fp[32], uint64_t generation,
                       const uint8_t independent_fp[32]);
bool bc_direct_has_signing_proof(const bc_direct_t *db, const uint8_t fp[32],
                                 uint64_t generation);
bool bc_direct_renew_due(const bc_direct_t *db, const uint8_t fp[32], uint64_t now_ms);

/* fp is the full fingerprint of a previously announced peer. sk is a
 * transient host-unsealed X25519 secret. Wipe the host copy after the call.
 * The producer fragments the encoded output if required by the link. */
bool bc_direct_begin(bc_direct_t *db, const bc_mesh_t *mesh, const uint8_t fp[32],
                     const uint8_t sk[32], uint64_t now_ms, uint64_t utc_ms,
                     bc_direct_frame_t *first);
/* Process one complete ATT value addressed to this device. sk is required
 * only when starting the responder on a complete M1, including reassembly.
 * All arguments are independent. Shared mesh scratch requires serialization. */
bc_direct_result_t bc_direct_receive(bc_direct_t *db, bc_direct_cache_t *cache,
                                     bc_mesh_t *mesh, const bc_link_t *link,
                                     const uint8_t *raw, size_t len, const uint8_t *sk,
                                     bc_direct_event_t *event);
/* Send a message or receipt only on the indicated current generation. */
bool bc_direct_send(bc_direct_t *db, const uint8_t fp[32], uint64_t generation,
                    const bc_private_t *item, uint64_t now_ms, uint64_t utc_ms,
                    bc_direct_frame_t *wire);
bool bc_direct_tick(bc_direct_t *db, uint64_t now_ms);
void bc_direct_forget(bc_direct_t *db, const uint8_t fp[32]);
void bc_direct_event_clear(bc_direct_event_t *event);
void bc_direct_clear(bc_direct_t *db, bc_direct_cache_t *cache);
#endif

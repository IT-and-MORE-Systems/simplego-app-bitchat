// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_WIRE_H
#define SIMPLEGO_BC_WIRE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BC_FRAME_MAX 16384u
#define BC_WORK_ARENA 65536u
#define BC_ANNOUNCE 0x01u
#define BC_PUBLIC 0x02u
#define BC_FRAGMENT 0x20u
#define BC_SYNC 0x21u

/* All views borrow immutable input. Optional pointers are NULL when absent.
 * sender, recipient and each hop are 8 bytes. signature is 64 bytes.
 * wire_payload includes the original-size prefix when compressed. */
typedef struct {
    uint8_t version, type, ttl, route_count;
    bool compressed, rsr;
    uint64_t timestamp;
    const uint8_t *sender, *recipient, *route, *signature, *wire_payload;
    size_t wire_len;
} bc_packet_t;

typedef struct {
    bc_packet_t packet;
    const uint8_t *data;
    size_t len, padding;
} bc_decoded_t;

/* One owner. Put the complete workspace in PSRAM, never on a task stack.
 * The next decode or compression invalidates any view of expanded bytes.
 * All arguments must refer to separate storage unless explicitly stated. */
typedef struct {
    union {
        max_align_t alignment;
        uint8_t arena[BC_WORK_ARENA];
    } scratch;
    size_t used, peak;
    uint8_t expanded[BC_FRAME_MAX];
} bc_wire_work_t;

bool bc_decode(bc_wire_work_t *work, const uint8_t *raw, size_t len, bc_decoded_t *out);
/* Re-emit an already validated wire representation or a locally prepared one.
 * padded selects iOS wire padding. BLE normally pads only 0x10 and 0x11. */
bool bc_encode(const bc_packet_t *p, bool padded, uint8_t *out, size_t cap, size_t *written);
/* Set payload fields for a new packet. May borrow data or work->expanded.
 * Do this once, before signing. Never recompress a received packet. */
bool bc_prepare(bc_wire_work_t *work, bc_packet_t *p, const uint8_t *data, size_t len,
                bool try_compression);
size_t bc_padding_target(size_t n, bool signing);
bool bc_preimage(const bc_packet_t *p, uint8_t *out, size_t cap, size_t *written);
bool bc_verify(bc_wire_work_t *work, const bc_packet_t *p, const uint8_t pk[32]);
/* A host-supplied, transient libsodium Ed25519 secret key. The caller wipes
 * its original immediately after use. This function makes no copy. */
bool bc_sign(bc_wire_work_t *work, const bc_packet_t *p, const uint8_t sk[64], uint8_t sig[64]);
bool bc_peer_id(const uint8_t noise_key[32], uint8_t id[8]);
bool bc_digest(bc_wire_work_t *work, const bc_decoded_t *d, uint8_t digest[32]);
void bc_wire_clear(bc_wire_work_t *work);
#endif

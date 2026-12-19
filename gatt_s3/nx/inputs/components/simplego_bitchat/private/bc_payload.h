// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_PAYLOAD_H
#define SIMPLEGO_BC_PAYLOAD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Bounds on logical payloads, after decompression. Outer frame and
 * reassembly limits may impose smaller sizes. */
#define BC_PAYLOAD_ANNOUNCE_MAX 4096u
#define BC_PAYLOAD_PUBLIC_MAX 65535u
#define BC_PAYLOAD_NICKNAME_MAX 255u
#define BC_PAYLOAD_KEY_BYTES 32u
#define BC_PAYLOAD_PEER_BYTES 8u
#define BC_PAYLOAD_NEIGHBORS_MAX 10u

typedef struct {
    const uint8_t *data;
    size_t len;
} bc_payload_view_t;

/* Nonempty UTF-8 bytes without embedded NUL. No terminator is implied. */
typedef bc_payload_view_t bc_text_t;

typedef struct {
    bc_text_t nickname;
    bc_payload_view_t noise_public_key;   /* Exactly 32 bytes. */
    bc_payload_view_t signing_public_key; /* Exactly 32 bytes. */
    bc_payload_view_t neighbors;          /* Concatenated 8-byte IDs or empty. */
    bool has_capabilities;
    uint64_t capabilities;                /* Must be zero if absent. */
} bc_announce_t;

/* Parse only. No authentication, key validation, or authorization.
 * Decoders borrow the unchanged input bytes and clear the view on failure.
 * Metadata objects and length outputs must not overlap any other argument.
 * The owner must count failures and discard the packet. */
bool bc_announce_decode(const uint8_t *payload, size_t len, bc_announce_t *view);
bool bc_public_decode(const uint8_t *payload, size_t len, bc_text_t *view);

/* Encode locally authored payloads only. Relay the original signed bytes,
 * since decoding skips extensions and encoding chooses a canonical order.
 * On failure, *written is zero and out is untouched. Announcement output
 * must be separate from all input spans. Public text may overlap out. */
bool bc_announce_encode(const bc_announce_t *value, uint8_t *out, size_t cap,
                        size_t *written);
bool bc_public_encode(const bc_text_t *value, uint8_t *out, size_t cap,
                      size_t *written);

#endif

// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_PRIVATE_H
#define SIMPLEGO_BC_PRIVATE_H

#include "bc_payload.h"

/* First byte of the plaintext inside an encrypted Noise transport packet. */
#define BC_PRIVATE_MESSAGE    0x01u
#define BC_PRIVATE_READ       0x02u
#define BC_PRIVATE_DELIVERED  0x03u
#define BC_PRIVATE_PEER_STATE 0x21u

/* Bytes, including the inner type byte only in the overall limit. */
#define BC_PRIVATE_ID_MAX   255u
#define BC_PRIVATE_TEXT_MAX 255u
#define BC_PRIVATE_MAX      (5u + BC_PRIVATE_ID_MAX + BC_PRIVATE_TEXT_MAX)

typedef struct {
    uint8_t type;
    bc_text_t message_id; /* Required for text, read and delivered. */
    bc_text_t text;       /* Required for text only. */
    bc_payload_view_t signing_public_key; /* Peer state only, 32 bytes. */
    uint64_t capabilities;                /* Peer state only. */
} bc_private_t;

/* Parse only after successful decryption and peer/session validation.
 * On success every span borrows the unchanged plaintext. Text has no NUL
 * terminator. On failure view is cleared. Count and drop failures. */
bool bc_private_decode(const uint8_t *data, size_t len, bc_private_t *view);

/* Zero-initialize unused fields. On failure *written is zero and out is
 * untouched. Keep metadata, output and input spans separate. Never send
 * the output in clear. Erase plaintext once consumed, on every path. */
bool bc_private_encode(const bc_private_t *value, uint8_t *out, size_t cap,
                       size_t *written);

#endif

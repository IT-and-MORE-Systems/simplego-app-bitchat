// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "bc_payload.h"

/* Standalone lab-only application payloads. Authenticate with the correct
 * sender, session and trust policy before parsing. No storage or dispatch.
 * Borrowed spans expire with the input. All input/output buffers disjoint. */
typedef struct {
    bc_text_t name, mime;
    bc_payload_view_t content;
} media_file_t;

typedef struct {
    const uint8_t *burst;
    uint16_t sequence, total;
    uint32_t duration_ms;
    uint8_t flags, count;
    bc_payload_view_t frame[8];
} media_voice_t;

bool media_file_parse(const uint8_t *data, size_t n, media_file_t *out);
bool media_file_emit(const media_file_t *in, uint8_t *data, size_t capacity, size_t *written);
bool media_voice_parse(const uint8_t *data, size_t n, media_voice_t *out);


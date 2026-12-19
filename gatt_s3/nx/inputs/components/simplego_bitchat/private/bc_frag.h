// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_FRAG_H
#define SIMPLEGO_BC_FRAG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#define BC_FRAG_SLOT_COUNT CONFIG_SGBC_ASSEMBLY_SLOTS
#define BC_FRAG_PER_SENDER CONFIG_SGBC_ASSEMBLIES_PER_SENDER
#endif

/* Configurable for the whole build. All users must see identical values. */
#ifndef BC_FRAG_SLOT_COUNT
#define BC_FRAG_SLOT_COUNT 8u
#endif
#ifndef BC_FRAG_PER_SENDER
#define BC_FRAG_PER_SENDER 2u
#endif

#define BC_FRAG_HEADER        13u
#define BC_FRAG_PAYLOAD_MAX   1280u
#define BC_FRAG_CHUNK_MAX     (BC_FRAG_PAYLOAD_MAX - BC_FRAG_HEADER)
#define BC_FRAG_MAX_COUNT     256u
#define BC_FRAG_FRAME_MAX     16384u
#define BC_FRAG_TIMEOUT_MS    30000u

typedef struct {
    uint8_t id[8];
    uint16_t index, total;
    uint8_t original_type;
    const uint8_t *data; /* Borrowed from the decoded outer payload. */
    size_t len;
} bc_frag_view_t;

typedef struct {
    uint8_t sender[8];          /* Original outer sender, not the last hop. */
    const uint8_t *recipient;   /* Exactly 8 bytes if present, else NULL. */
    uint64_t timestamp;         /* Outer timestamp, copied from the inner frame. */
    uint64_t scope;             /* Link generation for sync, 0 for shared live mesh. */
    uint8_t ttl;                /* May differ across relayed fragments. */
    bool rsr;                   /* Response to a sync request. */
} bc_frag_meta_t;

typedef enum {
    BC_FRAG_INVALID = -1,       /* Invalid arguments, format or sync context. */
    BC_FRAG_CONFLICT = -2,      /* Existing metadata or bytes would change. */
    BC_FRAG_FULL = -3,          /* No free slot or sender quota exhausted. */
    BC_FRAG_TOO_LARGE = -4,     /* Encoded frame cannot fit this profile. */
    BC_FRAG_OUTPUT = -5,        /* Retry final chunk with more output space. */
    BC_FRAG_STORED = 0,
    BC_FRAG_COMPLETE = 1,
    BC_FRAG_DUPLICATE = 2
} bc_frag_result_t;

/* Private layout for a caller-owned, zero-initialized PSRAM allocation.
 * The owner serializes all access. Do not copy this object onto the stack. */
typedef struct {
    uint64_t started_ms, scope, timestamp;
    uint8_t sender[8], recipient[8], id[8];
    uint16_t total, received, used;
    uint8_t original_type;
    bool rsr;
    uint16_t offset[BC_FRAG_MAX_COUNT], length[BC_FRAG_MAX_COUNT];
    uint8_t bytes[BC_FRAG_FRAME_MAX];
} bc_frag_slot_t;

typedef struct {
    uint64_t expired; /* Cumulative incomplete sets reaped, including automatic sweeps. */
    bc_frag_slot_t slots[BC_FRAG_SLOT_COUNT];
} bc_frag_pool_t;

/* Parse a decoded fragment payload. Nested fragments and empty chunks fail.
 * On success the view is valid only as long as payload stays unchanged. */
bool bc_frag_parse(const uint8_t *payload, size_t len, bc_frag_view_t *view);

/* Return the count or 0 if outside this profile. chunk_size excludes all
 * headers. The transport must ensure the encoded envelope fits the link. */
size_t bc_frag_count(size_t frame_len, size_t chunk_size);

/* Write one payload from the entire encoded inner frame. Use a fresh random
 * 8-byte ID per train. The caller supplies the ID and encodes the envelope.
 * Returns bytes written, or 0 on failure without touching the output. */
size_t bc_frag_encode(uint8_t *out, size_t cap, const uint8_t id[8],
                      uint8_t original_type, const uint8_t *frame,
                      size_t frame_len, size_t chunk_size, size_t index);

/* Pass monotonic milliseconds. This consumes one decoded fragment payload.
 * The pool and scalar outputs must not alias any other argument. The output
 * byte buffer may overlap the payload. On COMPLETE only, *written is the
 * length of the untrusted inner frame. Decode it, check the claimed type,
 * sender and context, verify authenticity and suppress inner forwarding.
 * Every other result sets *written to zero and leaves out untouched. */
bc_frag_result_t bc_frag_push(bc_frag_pool_t *pool, const bc_frag_meta_t *meta,
                              const uint8_t *payload, size_t len, uint64_t now_ms,
                              uint8_t *out, size_t cap, size_t *written);

/* An explicit sweep allows timely cleanup during silence. Returns sets expired. */
size_t bc_frag_expire(bc_frag_pool_t *pool, uint64_t now_ms);

/* Wipe all stored data and counters before releasing the pool. */
void bc_frag_clear(bc_frag_pool_t *pool);

#endif

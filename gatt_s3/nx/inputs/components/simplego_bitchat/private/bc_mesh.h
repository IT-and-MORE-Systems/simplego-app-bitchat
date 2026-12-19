// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_MESH_H
#define SIMPLEGO_BC_MESH_H

#include "bc_wire.h"
#include "bc_frag.h"
#include "bc_payload.h"
#include "bc_relay.h"

#define BC_LINK_VALUE_MAX 512u
#define BC_LIVE_SKEW_MS 120000u
#define BC_PEERS 32u
#define BC_REACHABLE_MS 60000u
#define BC_PENDING 16u
#define BC_FINISHED 32u

/* An adapter gives us one complete attribute value and a stable link slot.
 * No controller, operating system, connection handle or MAC address is used.
 * The owner checks per-link traffic limits before calling the worker. */
typedef struct {
    uint64_t now_ms, utc_ms;
    uint32_t links, central, ingress, jitter;
    const uint8_t *self; /* 8 bytes */
    bool relay, allow_fragment_relay;
    bool allow_direct_relay; /* Permit opaque directed traffic without a signature. */
    /* Trusted peer-to-slot results for this packet only. Use one live bit
     * for the final peer or explicit route successor, or zero if unknown. */
    uint32_t direct, next_hop;
    bool (*allow_peer)(const uint8_t fp[32], const uint8_t signing[32]);
    /* Read the static key only after a complete, admitted M1. */
    bool (*unseal_x)(void *ctx, uint8_t out[32]);
    void *unseal_ctx;
} bc_link_t;

typedef struct {
    size_t count, chunk, frame_len, value_budget;
    uint8_t id[8];
    const uint8_t *frame;
    bc_packet_t outer;
} bc_train_t;

/* The input is an immutable complete wire frame, valid until the last part.
 * id must be eight fresh CSPRNG bytes. budget is ATT value space, without
 * the ATT header. A frame that fits is sent directly, so init returns false. */
bool bc_split_init(bc_wire_work_t *work, const uint8_t *frame, size_t len,
                   const uint8_t id[8], size_t budget, bc_train_t *train);
bool bc_split_part(bc_wire_work_t *work, const bc_train_t *train, size_t index,
                   uint8_t *out, size_t cap, size_t *written);

typedef struct {
    bool occupied;
    uint8_t sender[8], noise[32], signing[32];
    uint64_t latest_announce, observed_ms;
} bc_peer_binding_t;

typedef struct {
    uint64_t ticket, directed_order;
    uint32_t eligible;
    uint8_t original_type; /* Distinguish public and transit fragment queues. */
    size_t len;
    uint8_t origin[8], stream[8];
    uint8_t frame[BC_LINK_VALUE_MAX];
} bc_pending_t;

typedef struct {
    uint64_t input, dropped, incomplete, duplicate, announcements, messages;
    uint64_t scheduled, cancelled, emitted, queue_full, queue_expired, bindings_full;
    uint64_t transit;
} bc_counts_t;

typedef struct {
    uint64_t time;
    uint8_t digest[32];
} bc_seen_t;

/* Recently verified streams. A duplicate last part must not reopen an empty
 * reassembly slot and exhaust the per-sender quota. */
typedef struct {
    uint64_t completed_ms, timestamp;
    uint8_t sender[8], stream[8];
} bc_finished_t;

/* Private, zero-initialized, single-worker PSRAM object. No allocation, locks,
 * timers or I/O inside this layer. Dispose with bc_mesh_clear before release. */
typedef struct {
    bc_wire_work_t work;
    uint8_t inner[BC_FRAME_MAX];
    bc_frag_pool_t fragments;
    bc_relay_cache_t relay;
    bc_pending_t pending[BC_PENDING];
    bc_peer_binding_t bindings[BC_PEERS];
    bc_seen_t recent[BC_RELAY_SEEN_COUNT];
    bc_finished_t finished[BC_FINISHED];
    size_t next, used, next_finished;
    uint64_t now;
    bc_counts_t counts;
} bc_mesh_t;

typedef enum {
    BC_REJECTED, BC_INCOMPLETE, BC_DUPLICATE, BC_DISCOVERED, BC_RECEIVED, BC_TRANSIT
} bc_rx_status_t;
typedef struct {
    bc_decoded_t decoded;
    bc_announce_t announce;
    bc_text_t text;
    bool reassembled;
} bc_rx_t;

/* Presence expires independently of the session binding. */
bool bc_mesh_reachable(const bc_peer_binding_t *peer, uint64_t now_ms);

/* Accept public discovery and text, or transit directed to a different peer.
 * BC_TRANSIT confirms scheduling only. It never exposes a view or establishes
 * the identity of a Noise endpoint. The owner separately dispatches private
 * traffic addressed to self. A public view borrows the input and workspace
 * until the next worker call. Never persist these spans. */
bc_rx_status_t bc_mesh_ingest(bc_mesh_t *s, const bc_link_t *link,
                              const uint8_t *raw, size_t len, bc_rx_t *view);
/* Drain repeatedly until false. Give at least BC_LINK_VALUE_MAX bytes.
 * Only the TTL byte changes. The owner checks each target MTU before sending.
 * Invoke disconnect before reusing a bit. Cancel all pending sends on disable. */
bool bc_mesh_poll(bc_mesh_t *s, uint64_t now_ms, uint32_t live,
                  uint8_t *raw, size_t cap, size_t *len, uint32_t *targets);
void bc_mesh_disconnect(bc_mesh_t *s, uint32_t mask);
void bc_mesh_cancel(bc_mesh_t *s);
void bc_mesh_clear(bc_mesh_t *s);
#endif

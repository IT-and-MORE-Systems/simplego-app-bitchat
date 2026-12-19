// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_RELAY_H
#define SIMPLEGO_BC_RELAY_H

#include <stdbool.h>
#include <stdint.h>

#define BC_RELAY_SEEN_COUNT 1000u
#define BC_RELAY_FRAGMENT_COUNT 128u
#define BC_RELAY_SEEN_MS 300000u
#define BC_RELAY_INGRESS_MS 3000u
#define BC_RELAY_BUCKETS 512u
#define BC_RELAY_KEY_BYTES 32u

/* Filled only by trusted code. No field here may grant admission on its own.
 * The owner checks parse, size, sender binding, timing, rate and signature
 * policy first. In particular, never set admitted on ANY crypto error. */
typedef struct {
    uint8_t type, original_type, ttl; /* original_type is 0 except on fragments */
    bool enabled, admitted, verified, allow_opaque;
    bool sender_self, recipient_self, directed, reassembled;
    bool routed, route_valid;   /* Validate version, lengths and unique hops first. */
    uint32_t links;             /* Stable, one bit per peer, including ingress. */
    uint32_t central;           /* Subset reached in our central role. */
    uint32_t ingress;           /* Exactly one source peer bit. */
    uint32_t direct, next_hop;  /* One live target bit each, or 0 if unavailable. */
    uint32_t jitter;            /* Independent uniform 32-bit sample. */
} bc_relay_meta_t;

typedef struct {
    uint8_t ttl, delay_ms;
    uint32_t targets;
    uint64_t ticket;
} bc_relay_plan_t;

typedef enum {
    BC_RELAY_DROP = 0, BC_RELAY_DUPLICATE, BC_RELAY_CANCELLED,
    BC_RELAY_SCHEDULED, BC_RELAY_WAIT, BC_RELAY_SEND
} bc_relay_result_t;

/* Private layout to support one zero-initialized, caller-owned PSRAM block.
 * Never allocate this on a task stack. Serialize every access on one worker.
 * A ticket is valid only for this cache and until reset. */
typedef struct {
    uint64_t born;
    uint8_t digest[BC_RELAY_KEY_BYTES];
    uint32_t targets, ingress;
    uint16_t chain;
    uint8_t ttl, delay, flags;
} bc_relay_entry_t;

typedef struct {
    uint64_t issued[2], last_ms;
    uint16_t heads[BC_RELAY_BUCKETS];
    bc_relay_entry_t entries[BC_RELAY_SEEN_COUNT + BC_RELAY_FRAGMENT_COUNT];
} bc_relay_cache_t;

/* All pointers are required and non-overlapping. The key is caller SHA-256
 * over sender[8] || BE64(timestamp) || type[1] || complete logical payload.
 * This base digest excludes routing, TTL, padding and signature. The transit
 * path further binds the recipient and signature class before lookup. */

/* Pure preview only. Does not deduplicate, arm a ticket or authorize a send. */
bool bc_relay_plan(const bc_relay_meta_t *m, const uint8_t key[32], bc_relay_plan_t *out);

/* Call after admission with monotonic time. On SCHEDULED retain the immutable
 * frame and ticket until take. CANCELLED identifies a waiting ticket to free.
 * Relay eligibility does not determine local delivery or local deduplication. */
bc_relay_result_t bc_relay_offer(bc_relay_cache_t *cache, const bc_relay_meta_t *m,
                                 const uint8_t key[32], uint64_t now_ms, bc_relay_plan_t *out);

/* Call even for zero delay. Only SEND authorizes emission. WAIT returns time
 * remaining. live_links must exclude disconnected or rebound peer slots.
 * Closing the relay or revoking trust requires discarding pending work. */
bc_relay_result_t bc_relay_take(bc_relay_cache_t *cache, uint64_t ticket,
                                uint32_t live_links, uint64_t now_ms, bc_relay_plan_t *out);

/* Cancel the owner's timer/frame queue first. Wipes the entire cache. */
void bc_relay_reset(bc_relay_cache_t *cache);

#endif

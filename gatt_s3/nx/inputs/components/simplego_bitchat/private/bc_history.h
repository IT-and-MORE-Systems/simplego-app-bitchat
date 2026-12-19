// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_HISTORY_H
#define SIMPLEGO_BC_HISTORY_H
#include "bc_mesh.h"

/* Optional, volatile public gossip. One serialized owner, zeroed PSRAM.
 * All link calls use link->ingress as the single physical slot bit.
 * peer is the current direct neighbor's eight-byte ID, never a relayed ID.
 * Require a new generation after disconnect, rebind or peer ambiguity. */
#define BC_HISTORY_LINKS 3u
#define BC_HISTORY_ITEMS 28u
#define BC_HISTORY_INTERVAL_MS 30000u
#define BC_HISTORY_REPLY_GAP_MS 20u

typedef struct {
    uint64_t stamp, hash;
    uint8_t sender[8], signing[32];
    uint16_t len;
    uint8_t raw[BC_LINK_VALUE_MAX];
} bc_history_item_t;

typedef struct {
    uint32_t generation, todo;
    uint64_t asked, answered, last_tx, stamp;
    uint8_t peer[8], sent;
    bool open, rate;
} bc_history_peer_t;

typedef struct {
    bc_history_item_t item[BC_HISTORY_ITEMS];
    bc_history_peer_t link[BC_HISTORY_LINKS];
    uint8_t input[BC_LINK_VALUE_MAX];
} bc_history_t;

/* Call only for a freshly authenticated public ANNOUNCE/MESSAGE or our
 * locally signed version. Consume the original mesh view first. Invalidates
 * mesh.work. Records up to 512 encoded bytes. A signed local announcement
 * must precede local text. False includes deliberate cache exclusions. */
bool bc_history_note(bc_history_t *h, bc_mesh_t *mesh, const uint8_t *raw,
                     size_t len, uint64_t utc_ms);

/* At most once per 30 s per active neighbor, plus initial discovery.
 * Does not arm receive until the owner reports successful submission.
 * Wipe the owner-supplied signing key after use, including on failure. */
bool bc_history_request(bc_history_t *h, bc_mesh_t *mesh, const bc_link_t *link,
                        const uint8_t peer[8], const uint8_t sk[64],
                        uint8_t *out, size_t cap, size_t *written);
void bc_history_sent(bc_history_t *h, const bc_link_t *link, const uint8_t peer[8],
                     uint32_t generation);

/* Route whole REQUEST_SYNC, RSR and TTL-zero fragments here. Successful
 * public results are mesh views, valid until the next worker call. Never
 * bind their original sender to the ingress link. BC_INCOMPLETE also
 * covers requests accepted for asynchronous reply. Unmarked TTL-zero
 * public messages go to bc_mesh_ingest directly. */
bc_rx_status_t bc_history_receive(bc_history_t *h, bc_mesh_t *mesh,
                                  const bc_link_t *link, const uint8_t peer[8],
                                  uint32_t generation, const uint8_t *raw,
                                  size_t len, bc_rx_t *view);

/* Send the resulting whole attribute only on this link and generation.
 * Cap at the actual ATT value budget. False includes no work or expired
 * link state. Retry polling between worker events. Never flood replies. */
bool bc_history_poll(bc_history_t *h, bc_mesh_t *mesh, const bc_link_t *link,
                     const uint8_t peer[8], uint32_t generation, uint8_t *out,
                     size_t cap, size_t *written);
/* Call during idle maintenance to erase expired entries even while offline.
 * A zero timestamp removes all stored data. */
void bc_history_expire(bc_history_t *h, uint64_t utc_ms);
void bc_history_clear(bc_history_t *h);
#endif

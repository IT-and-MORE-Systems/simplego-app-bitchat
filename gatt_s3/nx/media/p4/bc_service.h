// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_SERVICE_H
#define SIMPLEGO_BC_SERVICE_H
#include "binding.h"
#include "bc_history.h"
#include "bc_radio.h"
#include "bc_diag.h"
#include "bc_crypto.h"
#include "bc_primitives.h"
#include <string.h>

#define BC_COMMANDS 8u
#define BC_RX_DEPTH 20u
#define BC_TX_DEPTH 14u
#define BC_RECEIPTS 16u
#define BC_OUT_MAX (SGBC_PUBLIC_MAX + 86u)
#define BC_UUID 36u

typedef struct {
    uint64_t id;
    uint8_t to[32];
    bool private_chat;
    size_t len;
    uint8_t data[SGBC_PUBLIC_MAX];
} bc_command_t;
typedef struct {
    unsigned slot;
    uint32_t generation;
    size_t len;
    uint8_t data[BC_LINK_VALUE_MAX];
} bc_attr_t;

typedef struct {
    bc_command_t commands[BC_COMMANDS];
    bc_attr_t incoming[BC_RX_DEPTH];
    size_t pos, size, first, count;
    uint64_t rejected, full;
    bool present[BC_PEERS];
    sgbc_peer_t peers[BC_PEERS];
} bc_exchange_t;

typedef struct {
    uint64_t id, until, attempt;
    uint64_t generation;
    uint8_t peer[32], uuid[BC_UUID], text[SGBC_PRIVATE_MAX];
    size_t len;
    enum { WAIT_SESSION, SUBMITTING, AWAIT_ACK, ACKED } phase;
} bc_receipt_t;
typedef enum { OWN, TRANSIT, SYNC_REQUEST, SYNC_REPLY } bc_origin_t;
typedef struct {
    uint32_t targets, generations[BC_RADIO_LINKS];
    uint64_t expires, id;
    bool success, split, delivery_ack, force_train;
    size_t len, part;
    unsigned slot;
    bc_origin_t origin;
    bc_train_t train;
    uint8_t raw[BC_OUT_MAX];
} bc_tx_t;

typedef struct {
    uint8_t id[8];
    bool identified, ambiguous;
    uint64_t request, announce, start;
    unsigned inputs;
} bc_neighbor_t;

typedef struct {
    bc_radio_t radio;
    bc_radio_view_t view;
    bc_neighbor_t neighbors[BC_RADIO_LINKS];
    bc_exchange_t io; /* Only the runtime touches shared queue indices. */
    bc_direct_t *db; /* Separate internal allocation. */
    bc_mesh_t mesh;
    bc_direct_cache_t cache;
#define BC_PRIVATE_RECENT 32u
    struct {
        uint64_t generation[BC_SESSION_COUNT];
        uint32_t paths[BC_SESSION_COUNT];
        uint8_t keys[BC_PRIVATE_RECENT][32], values[BC_PRIVATE_RECENT][32];
        unsigned used, cursor;
    } guard;
    bc_direct_event_t event;
    pm_job_t media;
    bc_direct_frame_t encrypted;
    bc_history_t history;
    bc_receipt_t receipts[BC_RECEIPTS];
    bc_tx_t out[BC_TX_DEPTH];
    size_t head, count;
    bc_command_t command;
    bc_attr_t attr;
    uint8_t part[BC_LINK_VALUE_MAX], wire[BC_OUT_MAX];
    uint32_t links, central, writable;
    uint64_t now, utc, previous_stamp;
    uint64_t pace;
    const sgbc_host_t *h;
    const char *nickname;
    sgbc_stats_t stats;
    bool relay, history_enabled, pressure, fatal;
    sgbc_power_t power;
} bc_run_t;

/* Runtime-owned synchronization and snapshots. No callbacks under locks. */
bool bc_quitting(void);
bool bc_pressure(void);
bool bc_take_command(bc_run_t *s);
bool bc_take_attr(bc_run_t *s);
void bc_publish_peer(bc_run_t *s, unsigned index, const sgbc_peer_t *peer);
void bc_peer_session(bc_run_t *s, unsigned index, bool established, bool proof);
void bc_publish_stats(bc_run_t *s);
uint64_t bc_clock(void);

/* Worker-only protocol. All private material stays in the internal table or
 * short-lived buffers on the internal task stack. */
bool bc_open_identity(bc_run_t *s);
bool bc_loan_key(bc_run_t *s, uint8_t *x, uint8_t *signing);
bool bc_uuid(uint8_t out[BC_UUID]);
bool bc_run_step(bc_run_t *s);
void bc_cancel_work(bc_run_t *s);
#endif

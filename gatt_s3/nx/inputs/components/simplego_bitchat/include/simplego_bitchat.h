// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BITCHAT_H
#define SIMPLEGO_BITCHAT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/** One process-wide instance. All lengths are UTF-8 bytes excluding the NUL.
 * Call from task context only. A successful command means accepted for work.
 * Snapshot functions copy immediately. No caller buffer is retained. */
#define SGBC_NICK_MAX 255u
#define SGBC_PUBLIC_MAX 1024u
#define SGBC_PRIVATE_MAX 255u
#define SGBC_MAX_PEERS 32u
#define SGBC_OK 0
#define SGBC_NOT_FOUND 1 /* Only load may use this to authorize a fresh identity. */
#define SGBC_INVALID (-1)
#define SGBC_BUSY (-2)
#define SGBC_INACTIVE (-3)
#define SGBC_NO_MEMORY (-4)
#define SGBC_UNKNOWN_PEER (-5)

typedef enum { SGBC_OFF, SGBC_STARTING, SGBC_RUNNING, SGBC_STOPPING,
               SGBC_BLOCKED_MEMORY, SGBC_ERROR } sgbc_state_t;
typedef enum { SGBC_POWER_BALANCED, SGBC_POWER_LOW, SGBC_POWER_FAST } sgbc_power_t;
typedef enum { SGBC_PEER_JOINED, SGBC_PEER_UPDATED, SGBC_PEER_LEFT } sgbc_peer_event_t;
/** SENT means submitted on at least one complete local link. DELIVERED and
 * READ are claims from the authenticated private peer. FAILED also covers
 * expiry without a receipt, so it cannot prove the peer missed the text. */
typedef enum { SGBC_QUEUED, SGBC_SENT, SGBC_DELIVERED, SGBC_READ, SGBC_FAILED } sgbc_delivery_t;

typedef struct {
    uint8_t fingerprint[32]; /**< SHA-256 of the full static Noise public key. */
    char nickname[SGBC_NICK_MAX + 1u];
    bool session_active; /**< Full key matched on the active Noise session. */
    bool signing_proof; /**< Session also proved its announced signing key. */
} sgbc_peer_t;

typedef struct {
    uint8_t peer_fp[32];
    const char *text; /**< Borrowed until on_message returns. Copy sparingly. */
    size_t text_len;
    uint64_t timestamp_ms; /**< Sender-supplied UTC. Treat as untrusted. */
    bool is_private;
} sgbc_message_t;

typedef struct {
    sgbc_state_t state;
    uint64_t packets_in, packets_out, packets_relayed, packets_dropped;
    uint64_t duplicates, queue_full, messages_in, messages_sent;
    size_t internal_peak, psram_peak; /**< Component reservations only. */
    size_t stack_free_min; /**< Worker stack high-water free bytes, 0 if unknown. */
    size_t links, peers;
} sgbc_stats_t;

typedef struct {
    const char *nickname; /**< Copied by start. Required, 1..255 bytes. */
    bool relay; /**< Enable mesh forwarding. Also permits opaque private and fragment relay. */
    sgbc_power_t power;
    unsigned priority; /**< Positive FreeRTOS priority below LVGL. */
    bool public_history; /**< Enable bounded, RAM-only signed public sync. */
} sgbc_config_t;

/** Host bindings remain callable through shutdown and later wipe until replaced
 * by an accepted start. Storage belongs to one sealed profile namespace.
 * Return zero for success. Fail closed on any other storage error except
 * SGBC_NOT_FOUND from load. load uses *len as capacity then actual length.
 * No callback may retain borrowed buffers, log data, block the UI or call LVGL.
 * Events run on the component worker. Post copies to the UI's own queue.
 * mem_request and mem_release must be nonblocking and thread-safe, including
 * task bootstrap on the caller. All memory amounts are bytes. */
typedef struct {
    int (*load)(const char *key, void *buf, size_t *len);
    int (*store)(const char *key, const void *buf, size_t len);
    int (*wipe_all)(void);
    void (*on_peer)(const sgbc_peer_t *peer, sgbc_peer_event_t ev);
    void (*on_message)(const sgbc_message_t *msg);
    void (*on_delivery)(uint64_t local_msg_id, sgbc_delivery_t state);
    void (*on_state)(sgbc_state_t state);
    bool (*mem_request)(size_t bytes, bool internal);
    void (*mem_release)(size_t bytes, bool internal);
    uint64_t (*utc_ms)(void); /**< Required. Return 0 if time is untrusted. */
    bool (*entropy_ready)(void); /**< Required. Checked after radio sync and during use. */
    bool (*ble_claim)(void); /**< Exclusive BLE lease on a host-owned radio. */
    void (*ble_release)(void); /**< Release BLE only. Preserve Wi-Fi and SDIO. */
    void (*on_wipe)(bool ok); /**< Optional. Sealed namespace wipe result. */
    /** Optional sealed pin policy. A false result rejects this binding.
     * With no policy, discovered peers are unverified candidates. */
    bool (*allow_peer)(const uint8_t fp[32], const uint8_t signing_public[32]);
} sgbc_host_t;

/** Start asynchronously. Synchronous failure leaves no new worker.
 * A later failure is reported via on_state. Wait for OFF after stop. */
int sgbc_start(const sgbc_host_t *host, const sgbc_config_t *cfg);
/** Gate new work now, cancel pending sends and request cleanup. Idempotent. */
int sgbc_stop(void);
/** Stop and wipe the current or last host namespace, even if already OFF.
 * To erase before a first start, use the Phone's own sealed storage owner. */
int sgbc_wipe(void);
/** Accept signed public text. No end-to-end privacy and no delivery receipts. */
int sgbc_send_public(const char *text, uint64_t *local_msg_id);
/** Address a discovered peer by full fingerprint. Establish XX if necessary. */
int sgbc_send_private(const uint8_t peer_fp[32], const char *text, uint64_t *local_msg_id);
/** Copy up to max reachable entries. *count is the number copied.
 * With max == 0 return the total available and allow out == NULL. */
int sgbc_peers(sgbc_peer_t *out, size_t max, size_t *count);
/** Copy the local full Noise fingerprint while running. Never log this value. */
int sgbc_fingerprint_self(uint8_t out[32]);
/** Copy the current or most recently completed run's non-sensitive counters. */
int sgbc_stats(sgbc_stats_t *out);
/** Reduce load while retaining direct delivery. Cancels optional transit.
 * Clearing pressure restores only the relay policy selected at start. */
int sgbc_set_pressure(bool active);

#ifdef __cplusplus
}
#endif
#endif

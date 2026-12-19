// SPDX-License-Identifier: AGPL-3.0-only
#ifndef ESP_PLATFORM
#define _POSIX_C_SOURCE 200809L
#endif
#include "bc_service.h"
#ifdef ESP_PLATFORM
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "psa/crypto.h"
#define STACK_BYTES CONFIG_SGBC_WORKER_STACK
#define TCB_BYTES sizeof(StaticTask_t)
#define EXTRA_INTERNAL CONFIG_SGBC_BT_INTERNAL_RESERVE
#define EXTRA_EXTERNAL CONFIG_SGBC_BT_EXTERNAL_RESERVE
static portMUX_TYPE guard = portMUX_INITIALIZER_UNLOCKED;
#define LOCK() portENTER_CRITICAL(&guard)
#define UNLOCK() portEXIT_CRITICAL(&guard)
#else
#include <pthread.h>
#include <stdlib.h>
#include <time.h>
/* Exercise the grant policy on Linux. pthread stack allocation is OS-owned. */
#define STACK_BYTES 8192u
#define TCB_BYTES 512u
#define EXTRA_INTERNAL 12288u
#define EXTRA_EXTERNAL 65536u
static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;
#define LOCK() ((void)pthread_mutex_lock(&guard))
#define UNLOCK() ((void)pthread_mutex_unlock(&guard))
#endif

/* Static gate only. No queue, stack, key, task, timer or radio before start.
 * The last host is retained solely for an offline wipe. Never call out
 * to the host, radio or allocator while holding the gate. */
static struct {
    sgbc_host_t host;
    sgbc_config_t config;
    char nick[SGBC_NICK_MAX+1];
    bc_run_t *run;
    sgbc_stats_t stats;
    uint64_t serial, epoch;
    bool active, stop, wipe, pressure, finalizing, wipe_only, launching;
} g;

#define BOOT_BYTES (STACK_BYTES + TCB_BYTES + sizeof g + sizeof guard)
#define INTERNAL_BYTES (sizeof(bc_direct_t) + EXTRA_INTERNAL)
#define EXTERNAL_BYTES (sizeof(bc_run_t) + EXTRA_EXTERNAL)
_Static_assert(EXTERNAL_BYTES <= 512000u, "external budget exceeded");
_Static_assert(BOOT_BYTES + INTERNAL_BYTES <= 60000u, "internal budget exceeded");
_Static_assert(BC_PEERS == SGBC_MAX_PEERS, "peer table mismatch");

uint64_t bc_clock(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)esp_timer_get_time() / 1000u;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
#endif
}

static void pause_ms(unsigned ms)
{
#ifdef ESP_PLATFORM
    TickType_t ticks = pdMS_TO_TICKS(ms);
    vTaskDelay(ticks ? ticks : 1);
#else
    struct timespec ts = { .tv_sec = ms / 1000u, .tv_nsec = (long)(ms % 1000u) * 1000000L };
    (void)nanosleep(&ts, NULL);
#endif
}

static void *allocate(size_t n, bool internal)
{
#ifdef ESP_PLATFORM
    unsigned caps = MALLOC_CAP_8BIT | (internal ? MALLOC_CAP_INTERNAL : MALLOC_CAP_SPIRAM);
    return heap_caps_aligned_calloc(_Alignof(max_align_t), 1, n, caps);
#else
    (void)internal;
    return calloc(1, n);
#endif
}

static void erase_free(void *p, size_t n)
{
    if (!p) return;
    sodium_memzero(p, n);
#ifdef ESP_PLATFORM
    heap_caps_free(p);
#else
    free(p);
#endif
}

bool bc_quitting(void)
{
    LOCK();
    bool flag = g.stop;
    UNLOCK();
    return flag;
}

bool bc_pressure(void)
{
    LOCK();
    bool flag = g.pressure;
    UNLOCK();
    return flag;
}

static void report(sgbc_state_t state)
{
    LOCK();
    bool suppress = g.stop && (state == SGBC_STARTING || state == SGBC_RUNNING);
    if (!suppress) g.stats.state = state;
    UNLOCK();
    if (!suppress) g.host.on_state(state);
}

void bc_publish_stats(bc_run_t *s)
{
#ifdef ESP_PLATFORM
    s->stats.stack_free_min = (size_t)uxTaskGetStackHighWaterMark(NULL);
#endif
    LOCK();
    sgbc_state_t state = g.stats.state;
    g.stats = s->stats;
    g.stats.state = state;
    g.stats.packets_dropped += s->io.rejected;
    g.stats.queue_full += s->io.full;
    g.stats.peers = 0;
    for (size_t i = 0; i < BC_PEERS; ++i) g.stats.peers += s->io.present[i];
    UNLOCK();
}

void bc_publish_peer(bc_run_t *s, unsigned index, const sgbc_peer_t *peer)
{
    if (index >= BC_PEERS) return;
    bc_exchange_t *q = &s->io;
    LOCK();
    bool existed = q->present[index];
    q->present[index] = peer != NULL;
    if (peer) q->peers[index] = *peer;
    UNLOCK();
    if (!bc_quitting() && (existed || peer)) {
        s->h->on_peer(&q->peers[index], !peer ? SGBC_PEER_LEFT :
                      existed ? SGBC_PEER_UPDATED : SGBC_PEER_JOINED);
    }
    if (!peer) sodium_memzero(&q->peers[index], sizeof q->peers[index]);
}

void bc_peer_session(bc_run_t *s, unsigned index, bool established, bool proof)
{
    if (index >= BC_PEERS) return;
    sgbc_peer_t *p = s->io.peers + index;
    LOCK();
    bool changed = s->io.present[index] &&
                   (p->session_active != established || p->signing_proof != proof);
    if (changed) {
        p->session_active = established;
        p->signing_proof = proof;
    }
    UNLOCK();
    if (changed && !bc_quitting()) s->h->on_peer(p, SGBC_PEER_UPDATED);
}

static bool ingest(void *ctx, unsigned slot, uint32_t generation, const uint8_t *raw, size_t len)
{
    LOCK();
    bc_run_t *s = g.run;
    bool ok = s && ctx == s && !g.stop;
    if (ok) {
        bc_exchange_t *q = &s->io;
        if (!raw || slot >= BC_RADIO_LINKS || !generation || len < 22 || len > BC_LINK_VALUE_MAX ||
            q->count == BC_RX_DEPTH) {
            hit(q->count == BC_RX_DEPTH ? D_drop_rx_full : D_drop_rx_invalid);
            ++q->rejected;
            if (q->count == BC_RX_DEPTH) ++q->full;
            ok = false;
        } else {
            bc_attr_t *a = q->incoming + (q->first + q->count) % BC_RX_DEPTH;
            a->slot = slot;
            a->generation = generation;
            a->len = len;
            memcpy(a->data, raw, len);
            ++q->count;
        }
    }
    UNLOCK();
    return ok;
}

bool bc_take_attr(bc_run_t *s)
{
    bc_exchange_t *q = &s->io;
    LOCK();
    bool ok = q->count && !g.stop;
    if (ok) {
        s->attr = q->incoming[q->first];
        q->first = (q->first + 1u) % BC_RX_DEPTH;
        --q->count;
    }
    UNLOCK();
    return ok;
}

bool bc_take_command(bc_run_t *s)
{
    bc_exchange_t *q = &s->io;
    LOCK();
    bool ok = q->size != 0;
    if (ok) {
        s->command = q->commands[q->pos];
        memset(&q->commands[q->pos], 0, sizeof s->command);
        q->pos = (q->pos + 1u) % BC_COMMANDS;
        --q->size;
    }
    UNLOCK();
    return ok;
}

static bool sync_radio(bc_run_t *s)
{
    uint64_t start = bc_clock();
    while (!bc_quitting() && bc_clock() - start < 12000u) {
        bc_radio_view_t view = {0};
        if (!bc_radio_poll(&s->radio, &view)) return false;
        if (view.ready) return true;
        pause_ms(10);
    }
    return false;
}

static bool open_crypto(bc_run_t *s)
{
    if (!s->h->entropy_ready() || !s->h->utc_ms()) return false;
#ifdef ESP_PLATFORM
    if (psa_crypto_init() != PSA_SUCCESS) return false;
#endif
    return sodium_init() >= 0 && bc_open_identity(s);
}

static void run(void)
{
    const sgbc_host_t *h = &g.host;
    bc_run_t *s = NULL;
    bc_direct_t *db = NULL;
    bool internal = false, external = false, claimed = false, radio = false;
    bool error = false;
    LOCK();
    g.launching = false;
    UNLOCK();
    if (g.wipe_only) goto finish;
    report(SGBC_STARTING);
    if (bc_quitting()) goto finish;
    internal = h->mem_request(INTERNAL_BYTES, true);
    if (internal) external = h->mem_request(EXTERNAL_BYTES, false);
    LOCK();
    if (internal) g.stats.internal_peak += INTERNAL_BYTES;
    if (external) g.stats.psram_peak = EXTERNAL_BYTES;
    UNLOCK();
    if (internal && external) {
        db = allocate(sizeof *db, true);
        if (db) s = allocate(sizeof *s, false);
    }
    if (!s) {
        report(SGBC_BLOCKED_MEMORY);
        goto finish;
    }
    s->db = db;
    s->h = h;
    s->nickname = g.nick;
    s->relay = g.config.relay;
    s->history_enabled = g.config.public_history;
    s->power = g.config.power;
    LOCK();
    s->stats = g.stats;
    g.run = s;
    UNLOCK();
    if (bc_quitting()) goto finish;
    if (!h->utc_ms() || !(claimed = h->ble_claim())) {
        error = true;
        goto finish;
    }
    if (bc_quitting()) goto finish;
    radio = true;
    if (!bc_radio_start(&s->radio, s->power, ingest, s) ||
        !sync_radio(s) || bc_quitting() || !open_crypto(s)) {
        error = !bc_quitting();
        goto finish;
    }
    report(SGBC_RUNNING);
    while (!bc_quitting()) {
        if (!bc_run_step(s)) {
            error = !bc_quitting();
            break;
        }
        bc_publish_stats(s);
        pause_ms(10);
    }
finish:
    LOCK();
    g.stop = true;
    g.run = NULL;
    UNLOCK();
    if (error) report(SGBC_ERROR);
    report(SGBC_STOPPING);
    if (s) {
        bc_cancel_work(s);
        bc_publish_stats(s);
        /* Erase plaintext and sessions before a possibly slow radio stop.
         * The adapter can only access the first member and the RX callback,
         * which now rejects all offers without dereferencing their context. */
        _Static_assert(offsetof(bc_run_t, radio) == 0, "adapter must be first");
        sodium_memzero((unsigned char *)s + sizeof s->radio, sizeof *s - sizeof s->radio);
    }
    erase_free(db, sizeof *db);
    sodium_memzero(g.nick, sizeof g.nick);
    if (radio) {
        bool notified = false;
        while (!bc_radio_stop(&s->radio)) {
            /* Never return ownership or reuse the callback context if a
             * controller cannot yet confirm teardown. Keep retrying. */
            if (!notified) report(SGBC_ERROR);
            notified = true;
            pause_ms(500);
        }
    }
    if (claimed) h->ble_release();
    erase_free(s, sizeof *s);
    if (external) h->mem_release(EXTERNAL_BYTES, false);
    if (internal) h->mem_release(INTERNAL_BYTES, true);
    LOCK();
    g.finalizing = true;
    bool wipe = g.wipe;
    UNLOCK();
    if (wipe) {
        bool ok = h->wipe_all() == 0;
        if (!ok) report(SGBC_ERROR);
        if (h->on_wipe) h->on_wipe(ok);
    }
    h->mem_release(BOOT_BYTES, true);
    /* A new worker must never overtake the outgoing OFF callback. During
     * that final callback start/wipe return BUSY. Publish OFF to snapshot
     * readers only once all host callbacks have returned. */
    h->on_state(SGBC_OFF);
    LOCK();
    g.stats.state = SGBC_OFF;
    g.stats.links = g.stats.peers = 0;
    g.active = g.finalizing = false;
    UNLOCK();
}

#ifdef ESP_PLATFORM
static void worker(void *arg)
{
    (void)arg;
    run();
    vTaskDelete(NULL);
}
static bool launch(unsigned priority)
{
    return xTaskCreate(worker, "sgbc", STACK_BYTES, NULL, priority, NULL) == pdPASS;
}
#else
static void *worker(void *arg)
{
    (void)arg;
    run();
    return NULL;
}
static bool launch(unsigned priority)
{
    (void)priority;
    pthread_attr_t attr;
    pthread_t task;
    if (pthread_attr_init(&attr)) return false;
    bool ok = !pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) &&
              !pthread_create(&task, &attr, worker, NULL);
    (void)pthread_attr_destroy(&attr);
    return ok;
}
#endif

static size_t valid_string(const char *text, size_t limit)
{
    if (!text) return 0;
    size_t n = 0;
    while (n <= limit && text[n]) ++n;
    bc_text_t view;
    return n <= limit && bc_public_decode((const uint8_t *)text, n, &view) ? n : 0;
}

/* Gate is held on entry. Only bootstrap can fail before event delivery.
 * Restore the prior wipe binding if worker creation fails synchronously.
 * The worker may finish before launch returns. Check the epoch before
 * opening the wipe gate so an overlapping launch retains its own gate. */
static int begin_locked(const sgbc_host_t *host, const sgbc_config_t *cfg, size_t n)
{
    bool wipe = !host;
    sgbc_host_t old = g.host;
    sgbc_config_t old_config = g.config;
    if (!wipe) {
        g.host = *host;
        g.config = *cfg;
        g.config.nickname = NULL;
        memcpy(g.nick, cfg->nickname, n+1u);
    }
    g.active = g.launching = true;
    g.wipe_only = g.wipe = g.stop = wipe;
    g.pressure = false;
    g.stats = (sgbc_stats_t){.state = wipe ? SGBC_STOPPING : SGBC_STARTING,
                            .internal_peak = BOOT_BYTES};
    unsigned priority = g.config.priority;
    uint64_t epoch = ++g.epoch;
    UNLOCK();
    bool grant = g.host.mem_request(BOOT_BYTES, true);
    if (grant && launch(priority)) {
        LOCK();
        if (g.epoch == epoch) g.launching = false;
        UNLOCK();
        return SGBC_OK;
    }
    if (grant) g.host.mem_release(BOOT_BYTES, true);
    LOCK();
    g.host = old;
    g.config = old_config;
    g.active = g.launching = false;
    g.stats = (sgbc_stats_t){.state = SGBC_OFF};
    memset(g.nick, 0, sizeof g.nick);
    UNLOCK();
    return SGBC_NO_MEMORY;
}

int sgbc_start(const sgbc_host_t *host, const sgbc_config_t *cfg)
{
    if (!host || !cfg || !host->load || !host->store || !host->wipe_all ||
        !host->on_peer || !host->on_message || !host->on_delivery || !host->on_state ||
        !host->mem_request || !host->mem_release || !host->utc_ms || !host->entropy_ready ||
        !host->ble_claim || !host->ble_release || !cfg->priority ||
        (unsigned)cfg->power > SGBC_POWER_FAST) return SGBC_INVALID;
#ifdef ESP_PLATFORM
    if (cfg->priority >= configMAX_PRIORITIES) return SGBC_INVALID;
#endif
    size_t n = valid_string(cfg->nickname, SGBC_NICK_MAX);
    if (!n) return SGBC_INVALID;
    LOCK();
    if (g.active) {
        UNLOCK();
        return SGBC_BUSY;
    }
    return begin_locked(host, cfg, n);
}

int sgbc_stop(void)
{
    LOCK();
    if (g.active && !g.finalizing) {
        g.stop = true;
        g.stats.state = SGBC_STOPPING;
    }
    UNLOCK();
    return SGBC_OK;
}

int sgbc_wipe(void)
{
    LOCK();
    if (g.finalizing || g.launching || !g.host.wipe_all) {
        int rc = g.finalizing || g.launching ? SGBC_BUSY : SGBC_INACTIVE;
        UNLOCK();
        return rc;
    }
    if (!g.active) return begin_locked(NULL, NULL, 0);
    g.stop = g.wipe = true;
    g.stats.state = SGBC_STOPPING;
    UNLOCK();
    return SGBC_OK;
}

int sgbc_set_pressure(bool active)
{
    LOCK();
    bool ok = g.active && !g.stop;
    if (ok) g.pressure = active;
    UNLOCK();
    return ok ? SGBC_OK : SGBC_INACTIVE;
}

static int enqueue(const uint8_t *to, const char *text, uint64_t *id)
{
    if (!id) return SGBC_INVALID;
    *id = 0;
    size_t n = valid_string(text, to ? SGBC_PRIVATE_MAX : SGBC_PUBLIC_MAX);
    if (!n) return SGBC_INVALID;
    LOCK();
    if (!g.run || g.stop || g.stats.state != SGBC_RUNNING) {
        UNLOCK();
        return SGBC_INACTIVE;
    }
    bc_exchange_t *q = &g.run->io;
    if (to) {
        bool known = false;
        for (size_t i = 0; i < BC_PEERS; ++i)
            if (q->present[i] && sodium_memcmp(q->peers[i].fingerprint, to, 32) == 0) known = true;
        if (!known) {
            UNLOCK();
            return SGBC_UNKNOWN_PEER;
        }
    }
    if (q->size == BC_COMMANDS || g.serial == UINT64_MAX) {
        ++q->full;
        UNLOCK();
        return SGBC_BUSY;
    }
    bc_command_t *c = q->commands + (q->pos + q->size) % BC_COMMANDS;
    c->private_chat = to != NULL;
    if (to) memcpy(c->to, to, 32);
    c->len = n;
    memcpy(c->data, text, n);
    *id = c->id = ++g.serial;
    ++q->size;
    UNLOCK();
    return SGBC_OK;
}

int sgbc_send_public(const char *text, uint64_t *id)
{
    return enqueue(NULL, text, id);
}

int sgbc_send_private(const uint8_t to[32], const char *text, uint64_t *id)
{
    return to ? enqueue(to, text, id) : SGBC_INVALID;
}

int sgbc_peers(sgbc_peer_t *out, size_t max, size_t *count)
{
    if (!count || (max && !out)) return SGBC_INVALID;
    *count = 0;
    LOCK();
    bool ok = g.run && !g.stop && g.stats.state == SGBC_RUNNING;
    if (ok) {
        bc_exchange_t *q = &g.run->io;
        for (size_t i = 0; i < BC_PEERS; ++i) {
            if (!q->present[i]) continue;
            if (max && *count == max) break;
            if (max) out[*count] = q->peers[i];
            ++*count;
        }
    }
    UNLOCK();
    return ok ? SGBC_OK : SGBC_INACTIVE;
}

int sgbc_fingerprint_self(uint8_t out[32])
{
    if (!out) return SGBC_INVALID;
    LOCK();
    bool ok = g.run && !g.stop && g.stats.state == SGBC_RUNNING;
    if (ok) memcpy(out, g.run->db->fingerprint, 32);
    else memset(out, 0, 32);
    UNLOCK();
    return ok ? SGBC_OK : SGBC_INACTIVE;
}

int sgbc_stats(sgbc_stats_t *out)
{
    if (!out) return SGBC_INVALID;
    LOCK();
    *out = g.stats;
    UNLOCK();
    return SGBC_OK;
}

// SPDX-License-Identifier: AGPL-3.0-only
/* Linux service tests. Every fork precedes all worker threads in its parent.
 * Real component instances exchange only simulated GATT values. The control
 * channel compares public fingerprints independently of the protocol path. */
#define _POSIX_C_SOURCE 200809L
#include "test_radio.h"
#include "bc_crypto.h"
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

_Noreturn void fail_at(const char *file, int line)
{
    const char *name = strrchr(file, '/');
    fprintf(stderr, "service test failed: role=%d unit=%s line=%d\n",
            sim.role, name ? name + 1 : file, line);
    _Exit(1);
}

static uint64_t millis(clockid_t clock)
{
    struct timespec ts;
    CHECK(clock_gettime(clock, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void pause_ms(unsigned n)
{
    struct timespec ts = { n / 1000, (n % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) < 0) CHECK(errno == EINTR);
}

#define WAIT(cond) do { \
    uint64_t deadline_ = millis(CLOCK_MONOTONIC) + 6000; \
    while (!(cond)) { CHECK(millis(CLOCK_MONOTONIC) < deadline_); pause_ms(2); } \
} while (0)

/* One RAM-only mock namespace per process. Never emit or persist test data. */
static struct {
    uint8_t bytes[512];
    size_t size;
    atomic_uint stores, wiped, wipe_errors;
    atomic_bool fail_load, truncated, fail_store, fail_wipe;
} vault;
static struct {
    atomic_size_t reserved[2], peak[2];
    atomic_uint state[SGBC_ERROR + 1], delivery[SGBC_FAILED + 1];
    atomic_uint peer_joins, pub, priv, allowed;
    atomic_uint_fast64_t sent, delivered;
    atomic_bool leased, deny_lease, deny_ram[2], no_time, no_entropy;
    atomic_bool hold_running, hold_start, hold_off, deny_pin;
    pthread_t caller;
    uint8_t peer[32];
    atomic_bool peer_set;
} host;

static void in_worker(void)
{
    CHECK(!pthread_equal(pthread_self(), host.caller));
}

static int load(const char *key, void *buf, size_t *len)
{
    in_worker();
    CHECK(key && *key && buf && len);
    if (vault.fail_load) return -1;
    if (!vault.size) return SGBC_NOT_FOUND;
    if (*len < vault.size) return -1;
    *len = vault.size - (vault.truncated ? 1u : 0u);
    memcpy(buf, vault.bytes, *len);
    return 0;
}

static int store(const char *key, const void *buf, size_t len)
{
    in_worker();
    CHECK(key && *key && buf && len && len <= sizeof vault.bytes);
    if (vault.fail_store) return -1;
    memcpy(vault.bytes, buf, len);
    vault.size = len;
    ++vault.stores;
    return 0;
}

static int wipe_all(void)
{
    in_worker();
    CHECK(sim.opens == sim.closes);
    if (vault.fail_wipe) return -1;
    sodium_memzero(vault.bytes, sizeof vault.bytes);
    vault.size = 0;
    return 0;
}

static int wrong_namespace(void)
{
    fail_at(__FILE__, __LINE__);
}

static void wipe_done(bool ok)
{
    in_worker();
    if (ok) ++vault.wiped;
    else ++vault.wipe_errors;
}

static void state(sgbc_state_t s)
{
    in_worker();
    CHECK(s >= SGBC_OFF && s <= SGBC_ERROR);
    sim.running = s == SGBC_RUNNING;
    ++host.state[s];
    /* Test-only gates make stop during startup and queue saturation
     * deterministic. Production callbacks should always return promptly. */
    if (s == SGBC_STARTING) WAIT(!host.hold_start);
    if (s == SGBC_OFF) WAIT(!host.hold_off);
    if (s == SGBC_RUNNING) WAIT(!host.hold_running);
}

static void peer(const sgbc_peer_t *p, sgbc_peer_event_t event)
{
    in_worker();
    CHECK(p && memchr(p->nickname, 0, sizeof p->nickname));
    if (event == SGBC_PEER_JOINED) ++host.peer_joins;
}

enum { HISTORY_TEXTS = 6 };
static unsigned recovered;
static void message(const sgbc_message_t *m)
{
    in_worker();
    CHECK(m && m->text && m->timestamp_ms && sim.role != SOLO);
    if (sim.role != RELAY) {
        CHECK(host.peer_set && sodium_memcmp(host.peer, m->peer_fp, 32) == 0);
    }
    if (m->is_private) {
        CHECK(sim.role != RELAY && m->text_len == SGBC_PRIVATE_MAX);
        for (size_t i = 0; i < m->text_len; ++i)
            CHECK(m->text[i] == (i % 2 ? 'K' : 'Y'));
        ++host.priv;
    } else {
        CHECK(m->text_len == (sim.history ? 3u : 2u) && m->text[0] == 'x');
        if (sim.history) {
            unsigned index = (unsigned)(m->text[2] - 'a');
            CHECK(index < HISTORY_TEXTS && !(recovered & (1u << index)));
            recovered |= 1u << index;
        }
        if (sim.role != RELAY) CHECK(m->text[1] == (sim.role == FIRST ? '1' : '0'));
        ++host.pub;
    }
}

static void delivery(uint64_t id, sgbc_delivery_t s)
{
    in_worker();
    CHECK(s >= SGBC_QUEUED && s <= SGBC_FAILED);
    if (s == SGBC_SENT) host.sent = id;
    if (s == SGBC_DELIVERED) host.delivered = id;
    ++host.delivery[s];
}

static bool request(size_t bytes, bool internal)
{
    CHECK(bytes);
    if (host.deny_ram[internal]) return false;
    size_t used = atomic_fetch_add(&host.reserved[internal], bytes);
    CHECK(used + bytes <= (internal ? 60000u : 512000u));
    size_t old = host.peak[internal];
    while (old < used + bytes &&
           !atomic_compare_exchange_weak(&host.peak[internal], &old, used + bytes)) {}
    return true;
}

static void release(size_t bytes, bool internal)
{
    CHECK(bytes && atomic_fetch_sub(&host.reserved[internal], bytes) >= bytes);
}

static bool claim(void)
{
    in_worker();
    if (host.deny_lease) return false;
    CHECK(!atomic_exchange(&host.leased, true));
    return true;
}

static void relinquish(void)
{
    in_worker();
    CHECK(sim.opens == sim.closes && atomic_exchange(&host.leased, false));
}

static bool allow(const uint8_t fp[32], const uint8_t key[32])
{
    in_worker();
    CHECK(fp && key);
    ++host.allowed;
    return !host.deny_pin;
}

static bool entropy(void) { return !host.no_entropy; }
static uint64_t utc(void) { return host.no_time ? 0 : millis(CLOCK_REALTIME); }

static const sgbc_host_t hooks = {
    .load = load, .store = store, .wipe_all = wipe_all,
    .on_peer = peer, .on_message = message, .on_delivery = delivery,
    .on_state = state, .on_wipe = wipe_done, .allow_peer = allow,
    .mem_request = request, .mem_release = release,
    .utc_ms = utc, .entropy_ready = entropy, .ble_claim = claim, .ble_release = relinquish
};
static sgbc_config_t config = { .nickname = "a", .power = SGBC_POWER_BALANCED,
                                .priority = 2 };

static sgbc_stats_t stats(void)
{
    sgbc_stats_t result;
    CHECK(sgbc_stats(&result) == SGBC_OK);
    return result;
}

static void started(void)
{
    unsigned n = host.state[SGBC_RUNNING];
    CHECK(sgbc_start(&hooks, &config) == SGBC_OK);
    WAIT(host.state[SGBC_RUNNING] > n);
    CHECK(host.leased && sim.opens == sim.closes + 1);
    CHECK(host.reserved[0] && host.reserved[1]);
    sgbc_stats_t run = stats();
    CHECK(run.internal_peak == host.reserved[1] && run.psram_peak == host.reserved[0]);
}

static void off(unsigned before)
{
    WAIT(host.state[SGBC_OFF] > before);
    WAIT(!host.reserved[0] && !host.reserved[1]);
    CHECK(!host.leased && sim.opens == sim.closes);
    WAIT(stats().state == SGBC_OFF);
    uint8_t fp[32];
    CHECK(sgbc_fingerprint_self(fp) != SGBC_OK);
    sodium_memzero(fp, sizeof fp);
}

static void shutdown_service(bool wipe)
{
    unsigned n = host.state[SGBC_OFF], wipes = vault.wiped;
    CHECK((wipe ? sgbc_wipe() : sgbc_stop()) == SGBC_OK);
    off(n);
    if (wipe) CHECK(vault.wiped == wipes + 1 && vault.size == 0);
}

static void sync_bytes(int fd, const void *out, void *in, size_t size)
{
    struct pollfd poller = { .fd = fd, .events = POLLIN };
    CHECK(send(fd, out, size, MSG_NOSIGNAL) == (ssize_t)size);
    CHECK(poll(&poller, 1, 8000) == 1);
    CHECK(recv(fd, in, size, MSG_TRUNC) == (ssize_t)size);
}

static void barrier(int fd, uint8_t stage)
{
    uint8_t response;
    sync_bytes(fd, &stage, &response, 1);
    CHECK(response == stage);
}

static bool known(bool session)
{
    size_t count = 0;
    sgbc_peer_t list[2];
    CHECK(sgbc_peers(list, 2, &count) == SGBC_OK && count <= 2);
    bool match = false;
    for (size_t i = 0; i < count; ++i) {
        if (sodium_memcmp(list[i].fingerprint, host.peer, 32) == 0) {
            match = !session || (list[i].session_active && list[i].signing_proof);
        }
    }
    sodium_memzero(list, sizeof list);
    return match;
}

static void recover_history(int channel)
{
    /* Ensure the first anti-entropy exchange finished before simulating a
     * transmission gap. Several distinct messages exercise the probabilistic
     * summary. A hash collision can legitimately omit an individual item. */
    WAIT(sim.requests == 1);
    barrier(channel, 10);
    unsigned polls = sim.polls;
    WAIT(sim.polls >= polls + 6);
    for (unsigned i = 0; i < HISTORY_TEXTS; ++i) {
        char text[] = { 'x', sim.role == FIRST ? '0' : '1', (char)('a' + i), 0 };
        uint64_t id;
        CHECK(sgbc_send_public(text, &id) == SGBC_OK);
        WAIT(host.delivery[SGBC_SENT] == i + 1);
    }
    CHECK(sim.withheld == HISTORY_TEXTS && !host.pub && !sim.replies);
    barrier(channel, 11);
    sim.disconnected = true;
    WAIT(stats().links == 0);
    barrier(channel, 12);
    sim.disconnected = false;
    WAIT(sim.requests == 2 && sim.replies && host.pub);
    /* Replies are paced, and each is duplicated by the test adapter. Wait
     * for the queues to drain before checking one delivery per unique item. */
    barrier(channel, 13);
    pause_ms(500);
    unsigned local = sim.replies, remote = 0;
    sync_bytes(channel, &local, &remote, sizeof remote);
    CHECK(remote && remote <= HISTORY_TEXTS);
    WAIT(host.pub == remote);
    CHECK(!host.priv && !host.delivery[SGBC_DELIVERED]);
    barrier(channel, 14);
    shutdown_service(true);
}

static void endpoint(int channel, bool routed)
{
    started();
    uint8_t own[32];
    CHECK(sgbc_fingerprint_self(own) == SGBC_OK);
    sync_bytes(channel, own, host.peer, sizeof own);
    CHECK(sodium_memcmp(own, host.peer, sizeof own) != 0);
    host.peer_set = true;
    sodium_memzero(own, sizeof own);
    WAIT(known(false));
    WAIT(host.peer_joins >= (routed ? 2u : 1u));
    size_t count = 0;
    CHECK(sgbc_peers(NULL, 0, &count) == SGBC_OK && count == (routed ? 2u : 1u));
    CHECK(host.allowed >= count);
    barrier(channel, 1);
    if (sim.history) {
        recover_history(channel);
        return;
    }

    uint64_t pub = 0, priv = 0;
    /* An identical short routing prefix does not authorize a private send. */
    uint8_t wrong[32];
    memcpy(wrong, host.peer, sizeof wrong);
    wrong[31] ^= 1;
    CHECK(sgbc_send_private(wrong, "x", &priv) == SGBC_UNKNOWN_PEER);
    sodium_memzero(wrong, sizeof wrong);
    char text[3] = { 'x', sim.role == FIRST ? '0' : '1', 0 };
    CHECK(sgbc_send_public(text, &pub) == SGBC_OK);
    sodium_memzero(text, sizeof text);
    WAIT(host.pub && host.delivery[SGBC_SENT]);
    CHECK(host.sent == pub && sim.busy == 1);
    CHECK(sgbc_set_pressure(true) == SGBC_OK);
    barrier(channel, 2);

    /* Each side sends once. Keep the delivery receipt and read policy distinct. */
    for (int sender = FIRST; sender <= SECOND; ++sender) {
        if (sim.role == sender) {
            char secret[SGBC_PRIVATE_MAX + 1];
            for (size_t i = 0; i < SGBC_PRIVATE_MAX; ++i) secret[i] = i % 2 ? 'K' : 'Y';
            secret[SGBC_PRIVATE_MAX] = 0;
            CHECK(sgbc_send_private(host.peer, secret, &priv) == SGBC_OK && priv != pub);
            sodium_memzero(secret, sizeof secret);
            WAIT(host.delivery[SGBC_DELIVERED]);
            CHECK(host.delivered == priv && host.sent == priv);
        } else WAIT(host.priv);
        barrier(channel, (uint8_t)(3 + sender));
    }
    WAIT(known(true));
    CHECK(sgbc_set_pressure(false) == SGBC_OK);
    WAIT(stats().messages_in == 2 && stats().messages_sent == 2);
    CHECK(host.pub == 1 && host.priv == 1 && host.delivery[SGBC_DELIVERED] == 1);
    CHECK(!host.delivery[SGBC_READ] && !host.delivery[SGBC_FAILED]);
    if (sim.budget == 512) {
        CHECK(sim.replays == 1 && sim.handshakes && stats().packets_dropped > 0);
    } else CHECK(sim.fragments > 0);
    barrier(channel, 5);
    shutdown_service(true);
    sodium_memzero(host.peer, sizeof host.peer);
}

static void bridge(int finished)
{
    config.relay = true;
    started();
    struct pollfd p = { .fd = finished, .events = POLLIN };
    CHECK(poll(&p, 1, 20000) == 1);
    uint8_t pass;
    CHECK(read(finished, &pass, 1) == 1 && pass == 1);
    WAIT(stats().packets_relayed > 0);
    CHECK(host.pub == 2 && !host.priv && sim.fragments > 0);
    CHECK(!host.delivery[SGBC_DELIVERED]);
    shutdown_service(true);
}

static void path(bool routed, bool history)
{
    /* For the 3-process path there is deliberately no endpoint-to-endpoint
     * transport. The relay has one client slot and one server slot. */
    enum { CONTROL, A_LINK, B_LINK, FINISHED, N_PAIRS };
    int pair[N_PAIRS][2];
    for (size_t i = 0; i < N_PAIRS; ++i)
        CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair[i]) == 0);

    const int children = routed ? 3 : 2;
    for (int role = 0; role < children; ++role) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            alarm(30);
            host.caller = pthread_self();
            sim.role = role;
            sim.history = history;
            config.public_history = history;
            sim.links = role == RELAY ? 2 : 1;
            sim.budget = routed ? 244 : 512;
            sim.fd[0] = pair[A_LINK][role != FIRST];
            if (routed && role == SECOND) sim.fd[0] = pair[B_LINK][1];
            if (role == RELAY) sim.fd[1] = pair[B_LINK][0];
            int channel = role == RELAY ? -1 : pair[CONTROL][role];
            int finished = !routed || role == FIRST ? -1 : pair[FINISHED][role == RELAY];
            for (size_t i = 0; i < N_PAIRS; ++i)
                for (size_t j = 0; j < 2; ++j) {
                    int d = pair[i][j];
                    if (d != sim.fd[0] && d != sim.fd[1] && d != channel && d != finished)
                        CHECK(close(d) == 0);
                }
            if (role == RELAY) bridge(finished);
            else {
                endpoint(channel, routed);
                if (routed && role == SECOND) {
                    const uint8_t pass = 1;
                    CHECK(send(finished, &pass, 1, MSG_NOSIGNAL) == 1);
                }
            }
            exit(0);
        }
    }
    for (size_t i = 0; i < N_PAIRS; ++i)
        for (size_t j = 0; j < 2; ++j) CHECK(close(pair[i][j]) == 0);
    unsigned failed = 0;
    for (int i = 0; i < children; ++i) {
        int status;
        CHECK(wait(&status) > 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status)) ++failed;
    }
    CHECK(!failed);
}

static void denied(atomic_bool *fault, sgbc_state_t expected)
{
    unsigned n = host.state[SGBC_OFF], events = host.state[expected];
    unsigned running = host.state[SGBC_RUNNING];
    *fault = true;
    int result = sgbc_start(&hooks, &config);
    if (result == SGBC_OK) {
        off(n);
        CHECK(host.state[expected] > events);
    } else {
        CHECK(expected == SGBC_BLOCKED_MEMORY && result == SGBC_NO_MEMORY);
        CHECK(!host.reserved[0] && !host.reserved[1] && !host.leased);
    }
    CHECK(host.state[SGBC_RUNNING] == running);
    *fault = false;
}

static void lifecycle(void)
{
    uint64_t id;
    uint8_t before[32], after[32];
    CHECK(stats().state == SGBC_OFF);
    CHECK(sgbc_wipe() != SGBC_OK);
    CHECK(sgbc_send_public("x", &id) != SGBC_OK);
    CHECK(sgbc_start(NULL, &config) == SGBC_INVALID);
    CHECK(sgbc_start(&hooks, NULL) == SGBC_INVALID);
    sgbc_config_t bad = config;
    bad.nickname = "";
    CHECK(sgbc_start(&hooks, &bad) == SGBC_INVALID);
    bad.nickname = "\xc0\x80";
    CHECK(sgbc_start(&hooks, &bad) == SGBC_INVALID);
    bad = config;
    bad.priority = 0;
    CHECK(sgbc_start(&hooks, &bad) == SGBC_INVALID);
    sgbc_host_t missing = hooks;
    missing.entropy_ready = NULL;
    CHECK(sgbc_start(&missing, &config) == SGBC_INVALID);

    denied(&host.deny_ram[1], SGBC_BLOCKED_MEMORY);
    denied(&host.deny_ram[0], SGBC_BLOCKED_MEMORY);
    denied(&host.deny_lease, SGBC_ERROR);
    denied(&sim.fail_open, SGBC_ERROR);
    denied(&sim.fail_poll, SGBC_ERROR);
    denied(&host.no_time, SGBC_ERROR);
    denied(&host.no_entropy, SGBC_ERROR);
    denied(&vault.fail_load, SGBC_ERROR);
    denied(&vault.fail_store, SGBC_ERROR);
    CHECK(!vault.stores);

    /* Startup cancellation cannot be undone by late radio synchronization. */
    unsigned n = host.state[SGBC_OFF], starting = host.state[SGBC_STARTING];
    host.hold_start = true;
    CHECK(sgbc_start(&hooks, &config) == SGBC_OK);
    WAIT(host.state[SGBC_STARTING] > starting);
    CHECK(sgbc_stop() == SGBC_OK);
    host.hold_start = false;
    off(n);
    CHECK(!host.state[SGBC_RUNNING]);

    sim.links = 2;
    config.relay = true;
    started();
    CHECK(sgbc_start(&hooks, &config) != SGBC_OK);
    CHECK(sgbc_fingerprint_self(before) == SGBC_OK && vault.stores == 1);
    CHECK(sgbc_peers(NULL, 1, &(size_t){0}) == SGBC_INVALID);
    CHECK(sgbc_peers(NULL, 0, NULL) == SGBC_INVALID);
    CHECK(sgbc_stats(NULL) == SGBC_INVALID);
    CHECK(sgbc_fingerprint_self(NULL) == SGBC_INVALID);
    CHECK(sgbc_send_public("", &id) == SGBC_INVALID);
    CHECK(sgbc_send_public(NULL, &id) == SGBC_INVALID);
    CHECK(sgbc_send_public("x", NULL) == SGBC_INVALID);
    CHECK(sgbc_send_public("\xc0\x80", &id) == SGBC_INVALID);
    CHECK(sgbc_send_private(NULL, "x", &id) == SGBC_INVALID);
    char too_long[SGBC_PUBLIC_MAX + 2];
    memset(too_long, 'x', sizeof too_long);
    too_long[sizeof too_long - 1] = 0;
    CHECK(sgbc_send_public(too_long, &id) == SGBC_INVALID);
    CHECK(sgbc_send_private(before, too_long, &id) == SGBC_INVALID);
    test_offer_malformed();
    WAIT(stats().packets_dropped > 0);
    CHECK(!host.pub && !host.priv);
    host.deny_pin = true;
    test_offer_candidate(utc(), true);
    unsigned polls = sim.polls;
    WAIT(sim.polls >= polls + 3);
    CHECK(!host.allowed && !host.peer_joins);
    test_offer_candidate(utc(), false);
    WAIT(host.allowed);
    polls = sim.polls;
    WAIT(sim.polls >= polls + 3);
    size_t count = 0;
    CHECK(sgbc_peers(NULL, 0, &count) == SGBC_OK && !count && !host.peer_joins);
    host.deny_pin = false;
    /* Optional transit must stop under pressure. Discovery remains live. */
    CHECK(sgbc_set_pressure(true) == SGBC_OK);
    polls = sim.polls;
    WAIT(sim.polls >= polls + 2);
    test_offer_candidate(utc(), false);
    WAIT(host.peer_joins == 1);
    pause_ms(100);
    CHECK(!stats().packets_relayed);
    CHECK(sgbc_set_pressure(false) == SGBC_OK);
    polls = sim.polls;
    WAIT(sim.polls >= polls + 2);
    test_offer_candidate(utc(), false);
    WAIT(host.peer_joins == 2 && stats().packets_relayed);
    sim.retry_stop = true;
    shutdown_service(false);
    CHECK(!sim.retry_stop && vault.size != 0);

    /* An unreadable record must never authorize automatic key replacement. */
    denied(&vault.truncated, SGBC_ERROR);
    denied(&vault.fail_load, SGBC_ERROR);
    started();
    CHECK(sgbc_fingerprint_self(after) == SGBC_OK && vault.stores == 1);
    CHECK(sodium_memcmp(before, after, sizeof before) == 0);
    shutdown_service(false);

    /* A bootstrap refusal cannot change which namespace a later wipe uses. */
    sgbc_host_t other = hooks;
    other.wipe_all = wrong_namespace;
    host.deny_ram[1] = true;
    CHECK(sgbc_start(&other, &config) == SGBC_NO_MEMORY);
    host.deny_ram[1] = false;
    n = host.state[SGBC_OFF];
    vault.fail_wipe = true;
    CHECK(sgbc_wipe() == SGBC_OK);
    off(n);
    CHECK(vault.wipe_errors == 1 && vault.size);
    vault.fail_wipe = false;
    shutdown_service(true);
    started();
    CHECK(sgbc_fingerprint_self(after) == SGBC_OK && vault.stores == 2);
    CHECK(sodium_memcmp(before, after, sizeof before) != 0);
    sodium_memzero(before, sizeof before);
    sodium_memzero(after, sizeof after);
    shutdown_service(true);
}

static atomic_uint active_readers;
static atomic_bool quit;
static void *snapshots(void *unused)
{
    (void)unused;
    ++active_readers;
    while (!quit) {
        size_t count = 0;
        uint8_t self[32];
        sgbc_stats_t s = stats();
        CHECK(s.state <= SGBC_ERROR);
        int rc = sgbc_peers(NULL, 0, &count);
        CHECK((rc != SGBC_OK || count <= SGBC_MAX_PEERS));
        (void)sgbc_fingerprint_self(self);
        sodium_memzero(self, sizeof self);
        pause_ms(1);
    }
    return NULL;
}

static void races(void)
{
    /* Force backpressure without timing assumptions. stop must bypass a
     * completely full command queue and gate sends even during the callback. */
    host.hold_running = true;
    started();
    uint64_t ids[128];
    size_t accepted = 0;
    for (size_t i = 0; i < 128; ++i) {
        int rc = sgbc_send_public("x", &ids[i]);
        if (rc == SGBC_BUSY) break;
        CHECK(rc == SGBC_OK);
        for (size_t j = 0; j < i; ++j) CHECK(ids[j] != ids[i]);
        ++accepted;
    }
    CHECK(accepted && accepted < 128);
    unsigned n = host.state[SGBC_OFF];
    CHECK(sgbc_stop() == SGBC_OK);
    CHECK(sgbc_send_public("x", &ids[0]) != SGBC_OK);
    host.hold_off = true;
    host.hold_running = false;
    WAIT(host.state[SGBC_OFF] > n);
    CHECK(sgbc_start(&hooks, &config) == SGBC_BUSY);
    CHECK(sgbc_wipe() == SGBC_BUSY);
    host.hold_off = false;
    off(n);
    CHECK(!host.delivery[SGBC_SENT]);

    /* A wipe after an accepted start must also work before the new worker
     * enters its normal loop. It has to target exactly one namespace. */
    unsigned wiped = vault.wiped;
    n = host.state[SGBC_OFF];
    CHECK(sgbc_start(&hooks, &config) == SGBC_OK);
    CHECK(sgbc_wipe() == SGBC_OK);
    off(n);
    CHECK(vault.wiped == wiped + 1 && !vault.size);

    pthread_t readers[3];
    for (size_t i = 0; i < 3; ++i)
        CHECK(pthread_create(readers + i, NULL, snapshots, NULL) == 0);
    WAIT(active_readers == 3);
    for (unsigned i = 0; i < 16; ++i) {
        started();
        CHECK(sgbc_set_pressure(true) == SGBC_OK);
        CHECK(sgbc_set_pressure(false) == SGBC_OK);
        shutdown_service(i == 15);
    }
    quit = true;
    for (size_t i = 0; i < 3; ++i) CHECK(pthread_join(readers[i], NULL) == 0);
}

int main(void)
{
    struct rlimit core = {0, 0};
    CHECK(setrlimit(RLIMIT_CORE, &core) == 0);
    alarm(80);
    path(false, false);
    path(true, false);
    path(false, true);
    host.caller = pthread_self();
    lifecycle();
    races();
    printf("service: paths=3 nodes=2,3,2 live_public=4 private=4 delivered=4 sync_reconnects=2 "
           "readers=3 restart_cycles=16 radio_opens=%u radio_closes=%u "
           "host_internal_grant_peak=%zu host_external_grant_peak=%zu\n",
           (unsigned)sim.opens, (unsigned)sim.closes, (size_t)host.peak[1], (size_t)host.peak[0]);
    return 0;
}

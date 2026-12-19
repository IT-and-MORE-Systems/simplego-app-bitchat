// SPDX-License-Identifier: AGPL-3.0-only
/* Delivers one complete attribute per datagram. No IP, hardware or
 * addresses. The actual component still owns every protocol operation. */
#define _POSIX_C_SOURCE 200809L
#include "test_radio.h"
#include "bc_crypto.h"
#include "bc_direct.h"
#include "bc_primitives.h"
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

test_radio_t sim = { .role = SOLO, .fd = {-1, -1}, .budget = 512 };
static bc_radio_t *active;
static bc_radio_rx_t offer;
static void *context;
static uint32_t generation;
static bool first_poll;
static uint32_t announced[2];

bool bc_radio_start(bc_radio_t *r, sgbc_power_t power, bc_radio_rx_t rx, void *ctx)
{
    CHECK(!active && r && rx && power == SGBC_POWER_BALANCED);
    active = r;
    offer = rx;
    context = ctx;
    first_poll = true;
    ++generation;
    ++sim.opens;
    return !sim.fail_open;
}

bool bc_radio_poll(bc_radio_t *r, bc_radio_view_t *view)
{
    CHECK(active == r && view && sim.links <= 2);
    ++sim.polls;
    if (sim.fail_poll) return false;
    *view = (bc_radio_view_t){ .ready = true };
    if (sim.disconnected) {
        if (!first_poll) ++generation;
        first_poll = true;
        return true;
    }
    for (unsigned i = 0; i < sim.links; ++i) {
        view->link[i] = (bc_radio_link_t){
            .generation = generation, .budget = sim.budget,
            .central = sim.role == FIRST || (sim.role == RELAY && i == 1)
        };
        /* Let the worker publish the new slot before receiving on it. */
        if (first_poll || !sim.running || sim.fd[i] < 0) continue;
        uint8_t value[BC_LINK_VALUE_MAX];
        ssize_t n = recv(sim.fd[i], value, sizeof value, MSG_DONTWAIT | MSG_TRUNC);
        if (n < 0) {
            CHECK(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
        } else if (n > 0) {
            CHECK((size_t)n <= sim.budget && offer(context, i, generation, value, (size_t)n));
        }
        sodium_memzero(value, sizeof value);
    }
    first_poll = false;
    return true;
}

static void transmit(int fd, const uint8_t *value, size_t len)
{
    CHECK(send(fd, value, len, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)len);
}

bc_tx_result_t bc_radio_post(bc_radio_t *r, unsigned slot, uint32_t epoch,
                             const uint8_t *value, size_t len, unsigned tag)
{
    CHECK(slot<2);
    if ((tag & BC_TAG_MASK)==BC_TAG_PUB) CHECK(announced[slot]==epoch);
    if ((tag & BC_TAG_MASK)==BC_TAG_ANN && (tag & BC_LAST)) announced[slot]=epoch;
    CHECK(active == r && epoch == generation && slot < sim.links);
    CHECK(value && len >= 22 && len <= sim.budget);
    int fd = sim.fd[slot];
    if (fd < 0) return BC_TX_OK;
    /* Force the retry path on the first public text in either direction. */
    if (sim.role != RELAY && value[1] == BC_PUBLIC && !sim.busy) {
        ++sim.busy;
        return BC_TX_BUSY;
    }
    if (value[1] == BC_SYNC) {
        CHECK(sim.history && value[2] == 0);
        ++sim.requests;
    }
    if (sim.history && value[1] == BC_PUBLIC) {
        /* Model link loss after a successful local submission. On reconnect
         * only signed, TTL-zero RSR replies can reach the recipient. */
        if (value[2]) {
            ++sim.withheld;
            return BC_TX_OK;
        }
        CHECK(value[11] & 16u);
        ++sim.replies;
    }
    if (value[1] == BC_FRAGMENT) ++sim.fragments;
    if (value[1] == BC_HANDSHAKE) ++sim.handshakes;
    if (sim.role == RELAY && value[1] != BC_ANNOUNCE) CHECK(value[2] < 7);
    /* The test private text contains a long run of these bytes. Ensure no
     * contiguous 32-byte section of it crosses an untrusted adapter. */
    size_t run = 0;
    for (size_t i = 0; i < len; ++i) {
        run = value[i] == (run % 2 ? 'K' : 'Y') ? run + 1 : (value[i] == 'Y');
        CHECK(run < 32);
    }
    bool replay = sim.budget == 512 && value[1] == BC_ENCRYPTED && !sim.replays;
    if (replay) {
        /* Invalid ciphertext first must leave the receive window usable. */
        uint8_t altered[BC_LINK_VALUE_MAX];
        CHECK(len > 34 && value[0] == 1);
        memcpy(altered, value, len);
        altered[34] ^= 1;
        transmit(fd, altered, len);
        sodium_memzero(altered, sizeof altered);
    }
    transmit(fd, value, len);
    if (replay || (sim.budget == 512 && value[1] == BC_PUBLIC)) {
        transmit(fd, value, len);
        if (replay) ++sim.replays;
    }
    return BC_TX_OK;
}

void test_offer_malformed(void)
{
    /* Called on the test UI thread only after RUNNING and before stop. */
    const uint8_t bytes[BC_LINK_VALUE_MAX + 1] = {0};
    CHECK(active && offer);
    CHECK(!offer(context, BC_RADIO_LINKS, generation, bytes, 2));
    CHECK(!offer(context, 0, generation, bytes, sizeof bytes));
    CHECK(!offer(context, 0, generation, bytes, 0));
    CHECK(!offer(context, 0, generation, NULL, 2));
    (void)offer(context, 0, generation, bytes, 7);
}

bool bc_radio_stop(bc_radio_t *r)
{
    CHECK(active == r);
    if (atomic_exchange(&sim.retry_stop, false)) return false;
    offer = NULL;
    active = NULL;
    context = NULL;
    ++sim.closes;
    return true;
}

/* A fresh, self-signed candidate lets us distinguish host policy rejection
 * from both a malformed wire value and a stale link generation. */
void test_offer_candidate(uint64_t utc, bool stale)
{
    bc_wire_work_t *work = calloc(1, sizeof *work);
    CHECK(work);
    uint8_t x[32], pub[32], id[8], ed[32], secret[64], sig[64];
    CHECK(bc_random32(x) && bc_x_public(x, pub) && bc_peer_id(pub, id));
    sodium_memzero(x, sizeof x);
    CHECK(crypto_sign_keypair(ed, secret) == 0);
    uint8_t body[96], frame[256];
    const uint8_t name = 'x';
    bc_announce_t item = { .nickname = {&name, 1}, .noise_public_key = {pub, 32},
                          .signing_public_key = {ed, 32} };
    bc_packet_t p = { .version = 1, .type = BC_ANNOUNCE, .ttl = 7, .sender = id,
                      .timestamp = utc, .wire_payload = body };
    CHECK(bc_announce_encode(&item, body, sizeof body, &p.wire_len));
    CHECK(bc_sign(work, &p, secret, sig));
    sodium_memzero(secret, sizeof secret);
    p.signature = sig;
    size_t n;
    CHECK(bc_encode(&p, false, frame, sizeof frame, &n));
    bool ok = offer(context, 0, generation + (stale ? 1u : 0u), frame, n);
    CHECK(stale || ok);
    bc_wire_clear(work);
    free(work);
    sodium_memzero(frame, sizeof frame);
    sodium_memzero(body, sizeof body);
    sodium_memzero(sig, sizeof sig);
    sodium_memzero(pub, sizeof pub);
    sodium_memzero(id, sizeof id);
    sodium_memzero(ed, sizeof ed);
}

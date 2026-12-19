// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SGBC_TEST_RADIO_H
#define SGBC_TEST_RADIO_H
#include "bc_radio.h"
#include <stdatomic.h>

enum { FIRST, SECOND, RELAY, SOLO };

_Noreturn void fail_at(const char *file, int line);
#define CHECK(cond) do { if (!(cond)) fail_at(__FILE__, __LINE__); } while (0)

/* The test starts one service singleton in each process. Use a single local
 * socketpair per modeled link. A second pair coordinates the two endpoints. */
typedef struct {
    int role, fd[2];
    uint16_t budget;
    unsigned links;
    bool history;
    atomic_bool disconnected, running;
    atomic_uint requests, withheld, replies;
    atomic_uint opens, closes, fragments, handshakes, replays, busy, polls;
    atomic_bool fail_open, fail_poll, retry_stop;
} test_radio_t;
extern test_radio_t sim;
void test_offer_malformed(void);
void test_offer_candidate(uint64_t utc, bool stale);
#endif

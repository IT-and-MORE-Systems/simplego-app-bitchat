// SPDX-License-Identifier: AGPL-3.0-only
/* T-Deck Plus diagnostic host only. No public component API changes. */
#pragma once
#include "simplego_bitchat.h"

typedef enum {
    BM_BASE, BM_WORKER, BM_CLAIM, BM_PORT_ENTER, BM_INIT_ENTER, BM_INIT_EXIT,
    BM_ENABLE_ENTER, BM_ENABLE_EXIT, BM_PORT_EXIT, BM_TASK_ENTER, BM_TASK_EXIT,
    BM_SYNC, BM_PROVIDER, BM_RUNNING, BM_STOPPING, BM_DROP_ENTER, BM_DROP_EXIT,
    BM_SHUT_ENTER, BM_DISABLE_ENTER, BM_DISABLE_EXIT, BM_DEINIT_ENTER,
    BM_DEINIT_EXIT, BM_SHUT_EXIT, BM_RELEASE, BM_OFF, BM_POINTS
} bm_stage_t;

void bm_begin(void);
void bm_invalidate(void);
void bm_state(sgbc_state_t state);
void bm_record(bm_stage_t stage);
void bm_first_entropy(void);
void bm_first_provider(void);
int bm_report(void);

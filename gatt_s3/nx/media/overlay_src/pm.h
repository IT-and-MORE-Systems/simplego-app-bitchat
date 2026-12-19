// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "bc_direct.h"
#include "media_codec.h"
#define PM_BIT UINT64_C(256)
#define PM_LIMIT 15360u
enum {PM_JPEG=1,PM_NOTE,PM_CANCEL,PM_ARM};
typedef struct pm_host {
    void *ctx;
    bool (*authorized)(void *,const uint8_t *,const uint8_t *);
    bool (*commit)(void *,const uint8_t *,const uint8_t *,uint64_t);
    bool (*load)(void *,unsigned,media_file_t *);
    bool (*store)(void *,unsigned,const uint8_t *,size_t);
} pm_host_t;
typedef struct {
    uint64_t generation;
    uint8_t hash[32], frame[BC_FRAME_MAX];
    size_t size,index;
    bc_train_t split;
} pm_plan_t;
bool pm_ready(const bc_direct_t *,const bc_session_t *);
bool pm_prepare(bc_direct_t *,bc_session_t *,bc_mesh_t *,pm_plan_t *,unsigned,size_t,uint64_t,const uint8_t *);
bool pm_next(bc_direct_t *,bc_session_t *,bc_mesh_t *,pm_plan_t *,uint8_t *,size_t,size_t *);
bool pm_accept(bc_direct_t *,bc_session_t *,const bc_packet_t *,const uint8_t *,size_t);
void pm_clear(pm_plan_t *);


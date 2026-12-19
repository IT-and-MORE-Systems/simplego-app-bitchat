#pragma once
#include "pm.h"
#include <stdatomic.h>
typedef struct {
    pm_host_t io;
    atomic_uint pending, cancel, state, rx, tx, parts, failures, proved, last_kind, last_size;
    uint8_t peer[32];
} pm_binding_t;
extern pm_binding_t pm_binding;
typedef struct {
    pm_plan_t plan;
    uint64_t deadline;
    uint32_t link;
    unsigned kind;
    bool requested;
} pm_job_t;


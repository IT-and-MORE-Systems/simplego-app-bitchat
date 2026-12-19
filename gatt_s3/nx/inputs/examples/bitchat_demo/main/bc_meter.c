// SPDX-License-Identifier: AGPL-3.0-only
/* Step 3 lab overlay. Samples only free bytes and largest free block.
 * The console owns begin and report. The worker owns all intermediate
 * records, including synchronous SDK calls. No ISR or NimBLE callback hooks. */
#include "bc_meter.h"
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <inttypes.h>
#include "esp_bt.h"
#include "esp_heap_caps.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#if defined(ESP_PLATFORM)
#include "esp_idf_version.h"
#if !CONFIG_IDF_TARGET_ESP32S3 || !CONFIG_BT_CONTROLLER_ENABLED || \
    ESP_IDF_VERSION != ESP_IDF_VERSION_VAL(6,1,1)
#error "This measurement overlay is only for the S3 lab profile on ESP-IDF 6.1.1"
#endif
#elif !defined(BM_HOST_TEST)
#error "Select the isolated host test or the S3 diagnostic build"
#endif

typedef struct { uint32_t free_i, largest_i, free_e, largest_e; } bm_row_t;

static struct {
    bm_row_t values[BM_POINTS];
    unsigned next;
    atomic_bool active, complete;
} bm_data;
_Static_assert(sizeof bm_data <= 448, "meter state bound");

static bm_row_t snapshot(void)
{
    multi_heap_info_t p;
    heap_caps_get_info(&p, MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL);
    bm_row_t row = { .free_i = p.total_free_bytes, .largest_i = p.largest_free_block };
    heap_caps_get_info(&p, MALLOC_CAP_8BIT | MALLOC_CAP_SPIRAM);
    row.free_e = p.total_free_bytes;
    row.largest_e = p.largest_free_block;
    return row;
}

void bm_invalidate(void)
{
    atomic_store(&bm_data.complete, false);
    atomic_store(&bm_data.active, false);
}

void bm_record(bm_stage_t stage)
{
    if (!atomic_load(&bm_data.active)) return;
    if ((unsigned)stage >= BM_POINTS || (unsigned)stage != bm_data.next) {
        bm_invalidate();
        return;
    }
    bm_data.values[bm_data.next++] = snapshot();
    if (stage == BM_OFF) {
        atomic_store(&bm_data.active, false);
        atomic_store(&bm_data.complete, true);
    }
}

void bm_begin(void)
{
    bm_invalidate();
    bm_data.next = 0;
    atomic_store(&bm_data.active, true);
    bm_record(BM_BASE);
}

/* Storage also asks for entropy. Only the pre-PSA check is a boundary. */
void bm_first_entropy(void)
{
    if (atomic_load(&bm_data.active) && bm_data.next == BM_SYNC) bm_record(BM_SYNC);
}

void bm_first_provider(void)
{
    if (atomic_load(&bm_data.active) && bm_data.next == BM_PROVIDER) bm_record(BM_PROVIDER);
}

void bm_state(sgbc_state_t state)
{
    switch (state) {
    case SGBC_STARTING: bm_record(BM_WORKER); break;
    case SGBC_RUNNING: bm_record(BM_RUNNING); break;
    case SGBC_STOPPING: bm_record(BM_STOPPING); break;
    case SGBC_OFF: bm_record(BM_OFF); break;
    default: bm_invalidate(); break;
    }
}

static void emit(unsigned pos, bm_row_t row)
{
    printf("HEAP pos=%u free_i=%" PRIu32 " block_i=%" PRIu32
           " free_e=%" PRIu32 " block_e=%" PRIu32 "\n",
           pos, row.free_i, row.largest_i, row.free_e, row.largest_e);
}

/* Called only by the console after release, never by the component. */
int bm_report(void)
{
    sgbc_stats_t stats;
    if (!atomic_load(&bm_data.complete) || atomic_load(&bm_data.active) ||
        sgbc_stats(&stats) != SGBC_OK || stats.state != SGBC_OFF) return SGBC_INACTIVE;
    bm_row_t after = snapshot();
    for (unsigned i = 0; i < BM_POINTS; ++i) emit(i, bm_data.values[i]);
    emit(BM_POINTS, after);
    return SGBC_OK;
}

/* Static linker wrapping keeps every original call, argument and return value.
 * The original controller calls occur inside the original port init/deinit. */
#define BM_WRAP(fn, args, pass, enter, leave)                                    \
    extern __typeof__(fn) __real_##fn;                                           \
    extern __typeof__(fn) __wrap_##fn;                                           \
    esp_err_t __wrap_##fn args                                                   \
    {                                                                            \
        bm_record(enter);                                                        \
        esp_err_t rc = __real_##fn pass;                                         \
        if (rc == ESP_OK) bm_record(leave);                                      \
        else bm_invalidate();                                                    \
        return rc;                                                               \
    }

BM_WRAP(nimble_port_init, (void), (), BM_PORT_ENTER, BM_PORT_EXIT)
BM_WRAP(esp_bt_controller_init, (esp_bt_controller_config_t *cfg), (cfg), BM_INIT_ENTER, BM_INIT_EXIT)
BM_WRAP(esp_bt_controller_enable, (esp_bt_mode_t mode), (mode), BM_ENABLE_ENTER, BM_ENABLE_EXIT)
BM_WRAP(esp_nimble_enable, (void *task), (task), BM_TASK_ENTER, BM_TASK_EXIT)
BM_WRAP(esp_nimble_disable, (void), (), BM_DROP_ENTER, BM_DROP_EXIT)
BM_WRAP(nimble_port_deinit, (void), (), BM_SHUT_ENTER, BM_SHUT_EXIT)
BM_WRAP(esp_bt_controller_disable, (void), (), BM_DISABLE_ENTER, BM_DISABLE_EXIT)
BM_WRAP(esp_bt_controller_deinit, (void), (), BM_DEINIT_ENTER, BM_DEINIT_EXIT)

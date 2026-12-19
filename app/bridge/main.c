// SPDX-License-Identifier: AGPL-3.0-only
#include "sdkconfig.h"
#include "simplego_bitchat.h"
#include "bc_meter.h"
#include "bc_diag.h"
#include "bc_fixture.h"
#include "esp_bt.h"
#ifdef ESP_PLATFORM
#include "driver/usb_serial_jtag.h"
#include "esp_idf_version.h"
#if ESP_IDF_VERSION != ESP_IDF_VERSION_VAL(6, 1, 1)
#error "Review the USB Serial/JTAG polling contract for this IDF version"
#endif
#endif
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <psa/crypto.h>
#include <sodium.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#if !CONFIG_IDF_TARGET_ESP32S3 || !CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG || !CONFIG_VFS_SUPPORT_IO || !CONFIG_SGBC_SERVICE
#error "This console requires the native S3 demo profile"
#endif
#if !CONFIG_BT_CONTROLLER_ENABLED || CONFIG_BT_CTRL_MODEM_SLEEP || CONFIG_BT_CTRL_SLEEP_MODE_EFF || CONFIG_PM_ENABLE
#error "The S3 entropy contract requires the running native controller with sleep disabled"
#endif
#if CONFIG_LOG_DEFAULT_LEVEL || CONFIG_LOG_MAXIMUM_LEVEL || CONFIG_BT_NIMBLE_LOG_LEVEL != 4 || \
    !CONFIG_ESP_SYSTEM_PANIC_SILENT_REBOOT || !CONFIG_ESP_COREDUMP_ENABLE_TO_NONE || \
    CONFIG_BT_HCI_LOG_DEBUG_EN || CONFIG_BT_CTRL_LE_LOG_EN || CONFIG_BLE_LOG_ENABLED || \
    CONFIG_BT_NIMBLE_NVS_PERSIST || CONFIG_BT_NIMBLE_GATT_CACHING || CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE
#error "Use the silent, nonpersistent demo configuration"
#endif

enum { INTERNAL, EXTERNAL, POOLS, KEY_BYTES = 65 };
static const uint32_t caps[POOLS] = {MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL,
                                     MALLOC_CAP_8BIT | MALLOC_CAP_SPIRAM};
static const unsigned limits[POOLS] = {30000, 512000};
static atomic_uint grants[POOLS], faults;
static atomic_bool claimed, pending, wiping;
static atomic_uint failures, blocked, erased, wipe_failures;
static atomic_uint expected;
static int64_t anchor_us;
static uint64_t anchor_ms;

/* The start caller sets the clock before publishing the host. A new anchor
 * is accepted only after the previous run's OFF event. */
static uint64_t utc_ms(void)
{
    int64_t elapsed = esp_timer_get_time() - anchor_us;
    if (elapsed < 0 || !anchor_ms) return 0;
    return anchor_ms + (uint64_t)elapsed / 1000u;
}

static bool claim(void)
{
    bm_record(BM_CLAIM);
    return esp_bt_controller_get_status() == ESP_BT_CONTROLLER_STATUS_IDLE &&
           !atomic_exchange(&claimed, true);
}

static void release(void)
{
    bm_record(BM_RELEASE);
    if (!atomic_exchange(&claimed, false)) ++faults;
}

static bool entropy(void)
{
    bm_first_entropy();
    return atomic_load(&claimed) &&
           esp_bt_controller_get_status() == ESP_BT_CONTROLLER_STATUS_ENABLED;
}

/* This is a one-record, volatile test host. The RAM wrapping key lives for the
 * same lifetime as the record. It provides no protection from RAM capture. */
static struct {
    uint8_t wrap[crypto_secretbox_KEYBYTES], nonce[crypto_secretbox_NONCEBYTES];
    uint8_t box[KEY_BYTES + crypto_secretbox_MACBYTES];
    bool occupied;
} vault;

static int load_record(const char *key, void *out, size_t *len)
{
    bm_first_provider();
    if (!key || strcmp(key, "identity.v1") || !out || !len || *len < KEY_BYTES) return -1;
    if (!vault.occupied) return SGBC_NOT_FOUND;
    if (crypto_secretbox_open_easy(out, vault.box, sizeof vault.box, vault.nonce, vault.wrap)) {
        sodium_memzero(out, KEY_BYTES);
        return -1;
    }
    *len = KEY_BYTES;
    return 0;
}

static int clear_record(void)
{
    sodium_memzero(&vault, sizeof vault);
    return 0;
}

static int store_record(const char *key, const void *buf, size_t len)
{
    if (!key || strcmp(key, "identity.v1") || !buf || len != KEY_BYTES ||
        vault.occupied || !entropy()) return -1;
    if (psa_generate_random(vault.wrap, sizeof vault.wrap) != PSA_SUCCESS ||
        psa_generate_random(vault.nonce, sizeof vault.nonce) != PSA_SUCCESS ||
        crypto_secretbox_easy(vault.box, buf, len, vault.nonce, vault.wrap)) {
        clear_record();
        return -1;
    }
    vault.occupied = true;
    return 0;
}

static bool reserve(size_t bytes, bool internal)
{
    unsigned pool = internal ? INTERNAL : EXTERNAL;
    if (bytes > limits[pool]) return false;
    unsigned current = atomic_load(&grants[pool]);
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        if (current > limits[pool] - bytes) return false;
        if (atomic_compare_exchange_strong(&grants[pool], &current, current + (unsigned)bytes))
            return true;
    }
    return false;
}

static void unreserve(size_t bytes, bool internal)
{
    unsigned pool = internal ? INTERNAL : EXTERNAL;
    if (bytes > limits[pool] || atomic_load(&grants[pool]) < bytes) { ++faults; return; }
    atomic_fetch_sub(&grants[pool], (unsigned)bytes);
}

static void state_event(sgbc_state_t state)
{
    bm_state(state);
    if (state == SGBC_BLOCKED_MEMORY) ++blocked;
    if (state == SGBC_ERROR) { hit(D_gatt_worker_error); ++failures; }
    if (state == SGBC_OFF) {
        atomic_store(&expected, 0);
        atomic_store(&pending, false);
    }
}

static void wipe_event(bool ok)
{
    bm_invalidate();
    if (ok) ++erased;
    else ++wipe_failures;
    atomic_store(&wiping, false);
}

#include "device.inc"
static struct {
    unsigned errors, eio, bursts, last, streak, longest, recovered_ms, poll_gap_ms;
    int64_t since, previous;
} usb;
static bool usb_fault(int error, int64_t now)
{
    unsigned gap = usb.previous ? (unsigned)((now-usb.previous)/1000) : 0;
    if (gap > usb.poll_gap_ms) usb.poll_gap_ms=gap;
    usb.previous=now;
    if (error && error!=EAGAIN && error!=EWOULDBLOCK) {
        if (!usb.streak) { usb.since=now; ++usb.bursts; }
        ++usb.errors;
        if (error==EIO) ++usb.eio;
        usb.last=(unsigned)error;
        if (++usb.streak > usb.longest) usb.longest=usb.streak;
        return true;
    }
    if (usb.streak) usb.recovered_ms=(unsigned)((now-usb.since)/1000);
    usb.streak=0;
    return false;
}
#include "console.inc"

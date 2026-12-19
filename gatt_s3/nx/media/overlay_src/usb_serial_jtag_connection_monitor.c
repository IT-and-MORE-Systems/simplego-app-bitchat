/*
 * SPDX-FileCopyrightText: 2023-2024 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdbool.h>
#include "driver/usb_serial_jtag.h"
#include "hal/usb_serial_jtag_ll.h"
#include "freertos/FreeRTOS.h"
#include "esp_private/startup_internal.h"
#include "esp_freertos_hooks.h"
#include "esp_pm.h"
#include "esp_timer.h"
#include "soc/soc.h"
#include "soc/usb_serial_jtag_reg.h"
#include "esp_private/rtc_clk.h"
#include "esp_check.h"
#include "sdkconfig.h"

static volatile bool s_usb_serial_jtag_conn_status;
#if CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION
static esp_pm_lock_handle_t s_usb_serial_jtag_pm_lock;
#endif

// SimpleGo S3 diagnostic modification. Use elapsed microseconds because
// a late SysTick ISR can service multiple ticks in immediate succession.
// Only the registered per-core tick hook owns this state after startup.
#define USJ_CONFIRM_US UINT64_C(3000)
static uint64_t no_sof_since_us;
static bool confirming_loss;
static uint32_t previous_frame;
static bool previous_advanced;
static inline __attribute__((always_inline)) uint32_t received_frame(void)
{
    return REG_READ(USB_SERIAL_JTAG_FRAM_NUM_REG) & USB_SERIAL_JTAG_SOF_FRAME_INDEX;
}

static __attribute__((unused)) const char *USB_SERIAL_JTAG_CONN_MONITOR_TAG = "usb_serial_jtag";

bool usb_serial_jtag_is_connected(void)
{
    return s_usb_serial_jtag_conn_status;
}

static void IRAM_ATTR usb_serial_jtag_sof_tick_hook(void)
{
    // Never clear a low flag. An SOF between a negative read and a
    // write-one-to-clear operation would otherwise vanish unobserved.
    bool sof_received = (usb_serial_jtag_ll_get_intraw_mask() & USB_SERIAL_JTAG_INTR_SOF) != 0;
    if (sof_received) {
        usb_serial_jtag_ll_clr_intsts_mask(USB_SERIAL_JTAG_INTR_SOF);
    }
    const uint32_t frame = received_frame();
    const bool advanced = ((frame - previous_frame) & 0x7ffu) == 1u;
    // S3 FRAM_NUM is the index of the last received SOF, not a local clock.
    // Two successive +1 transitions can corroborate live traffic during a
    // missed interrupt. A static, reset or isolated index cannot reconnect.
    if (!sof_received && s_usb_serial_jtag_conn_status && advanced && previous_advanced) {
        sof_received = true;
    }
    previous_frame = frame;
    previous_advanced = advanced && !sof_received;
    if (sof_received) {
        confirming_loss = false;
    }
    if (s_usb_serial_jtag_conn_status != sof_received) {
        if (!sof_received) {
            const uint64_t now_us = (uint64_t)esp_timer_get_time();
            if (!confirming_loss) {
                no_sof_since_us = now_us;
                confirming_loss = true;
                return;
            }
            // Unsigned elapsed time also fails closed on a backwards clock.
            if (now_us - no_sof_since_us < USJ_CONFIRM_US) {
                return;
            }
            // Close the race at the decision boundary. Leave a newly latched
            // flag for the next tick to consume, even if the interrupt was late.
            if (usb_serial_jtag_ll_get_intraw_mask() & USB_SERIAL_JTAG_INTR_SOF) {
                confirming_loss = false;
                return;
            }
            previous_advanced = false;
            confirming_loss = false;
#if CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION
            esp_pm_lock_release(s_usb_serial_jtag_pm_lock);
#endif
#if USB_SERIAL_JTAG_LL_PHY_DEPENDS_ON_BBPLL
            rtc_clk_bbpll_remove_consumer();
#endif
            s_usb_serial_jtag_conn_status = false;
        } else {
            // USJ re-connected
#if CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION
            esp_pm_lock_acquire(s_usb_serial_jtag_pm_lock);
#endif
#if USB_SERIAL_JTAG_LL_PHY_DEPENDS_ON_BBPLL
            rtc_clk_bbpll_add_consumer();
#endif
            s_usb_serial_jtag_conn_status = true;
        }
    }
}

ESP_SYSTEM_INIT_FN(usb_serial_jtag_conn_status_init, SECONDARY, BIT(0), 230)
{
#if CONFIG_USJ_NO_AUTO_LS_ON_CONNECTION
    ESP_RETURN_ON_ERROR(esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "usb_serial_jtag", &s_usb_serial_jtag_pm_lock),
                        USB_SERIAL_JTAG_CONN_MONITOR_TAG, "create NO_LIGHT_SLEEP lock failed");
    // We always assume it is connected at first, so acquires the lock to avoid auto light sleep
    esp_pm_lock_acquire(s_usb_serial_jtag_pm_lock);
#endif
#if USB_SERIAL_JTAG_LL_PHY_DEPENDS_ON_BBPLL
// TODO: esp32p4 USJ rely on SPLL, if it will also be disabled during sleep, we need to call spll_add_consumer? IDF-9947
    rtc_clk_bbpll_add_consumer();
#endif
    s_usb_serial_jtag_conn_status = true;
    confirming_loss = false;

    previous_frame = received_frame();
    previous_advanced = false;
    return esp_register_freertos_tick_hook(usb_serial_jtag_sof_tick_hook);
}

void usb_serial_jtag_connection_monitor_include(void)
{
    // Linker hook function, exists to make the linker examine this file
}

// SPDX-License-Identifier: AGPL-3.0-only
/* ESP-Hosted 3.1.0, RPC V2 only. The Phone owns the active SDIO transport.
 * Included by bc_nimble.c on P4. Adapted from the Step 0 capability probe. */
#include <stdint.h>
#include "sdkconfig.h"
#include "esp_err.h"
#include "eh_common_caps.h"
#include "eh_common_fw_version.h"
#include "eh_host_feat_rpc.h"
#include "eh_host_feat_rpc_ext_v2_types.h"
#include "eh_host_mcu_transport_init_event.h"
#include "eh_host_mcu_transport_state.h"

#if !defined(CONFIG_IDF_TARGET_ESP32P4) || !defined(CONFIG_ESP_HOSTED_HOST_TRANSPORT_BUS_SDIO_READY)
#error "This transport requires ESP32-P4 with an existing Hosted SDIO transport"
#endif

_Static_assert(PROJECT_VERSION_MAJOR_1 == 3 && PROJECT_VERSION_MINOR_1 == 1 &&
               PROJECT_VERSION_PATCH_1 == 0, "Review the Hosted version before use");

typedef struct {
    uint32_t version;
    bool c6, wifi, hci, ble, active, rpc, ready;
} cp_status_t;

static bool link_active(void)
{
    return eh_host_transport_state_get() == EH_HOST_MCU_TRANSPORT_TX_ACTIVE &&
           eh_host_feat_rpc_is_running();
}

/* Hosted matches the transaction ID and consumes the request, including on
 * timeout. Check the returned operation and status before touching its union. */
static eh_rpc_ctrl_cmd_t *exchange(int32_t operation, int32_t expected,
                                   eh_rpc_ctrl_cmd_t *request)
{
    void *result = NULL;
    request->rsp_timeout_ms = 2500;
    int rc = eh_host_feat_rpc_request_sync(operation, request, &result);
    eh_rpc_ctrl_cmd_t *reply = result;
    if (rc != 0 || !reply || reply->msg_id != expected ||
        reply->resp_event_status != ESP_OK) {
        if (reply) {
            eh_rpc_ctrl_cmd_free(reply);
        }
        return NULL;
    }
    return reply;
}

static cp_status_t inspect_cp(void)
{
    cp_status_t s = {0};
    if (!link_active()) {
        return s;
    }
    s.active = true;
    const uint8_t caps = eh_host_mcu_transport_get_capabilities();
    const uint32_t ext = eh_host_mcu_transport_get_ext_capabilities();
    const uint8_t chip = eh_host_mcu_transport_get_chip_id();
    s.version = eh_host_mcu_transport_get_fw_version();
    s.c6 = chip == EH_PRIV_FIRMWARE_CHIP_ESP32C6;
    s.wifi = (caps & ESP_WLAN_SDIO_SUPPORT) && (ext & ESP_WLAN_SUPPORT);
    s.hci = (caps & ESP_BT_SDIO_SUPPORT) != 0;
    s.ble = (caps & ESP_BLE_ONLY_SUPPORT) != 0;

    /* The published capabilities come from the last init event. Reject stale
     * metadata if a live read is missing, disagrees or straddles a link change. */
    eh_rpc_ctrl_cmd_t *req = eh_rpc_ctrl_cmd_alloc();
    if (!req) {
        return s;
    }
    eh_rpc_ctrl_cmd_t *reply = exchange(RPC_ID__Req_GetCoprocessorFwVersion,
                                        RPC_ID__Resp_GetCoprocessorFwVersion, req);
    if (!reply) {
        return s;
    }
    const eh_rpc_fw_version_t *v = &reply->u.fw_version;
    s.rpc = v->chip_id == chip && v->major == EH_VERSION_MAJOR(s.version) &&
            v->minor == EH_VERSION_MINOR(s.version) && v->patch == EH_VERSION_PATCH(s.version);
    eh_rpc_ctrl_cmd_free(reply);

    const bool stable = link_active() && chip == eh_host_mcu_transport_get_chip_id() &&
                        caps == eh_host_mcu_transport_get_capabilities() &&
                        ext == eh_host_mcu_transport_get_ext_capabilities() &&
                        s.version == eh_host_mcu_transport_get_fw_version();
    const bool conflict = (caps & (ESP_BT_UART_SUPPORT | ESP_BT_SPI_SUPPORT |
                                   ESP_BR_EDR_ONLY_SUPPORT | ESP_WLAN_SPI_SUPPORT)) ||
                          (ext & (ESP_WLAN_UART_SUPPORT | EH_EXT_CAP_BT_INTERFACE));
    s.ready = stable && !conflict && s.c6 && s.wifi && s.hci && s.ble && s.rpc &&
              s.version == EH_VERSION_VAL(3, 1, 0);
    return s;
}

#include "esp_hosted_bt_host_stack.h"

#if defined(CONFIG_BT_CONTROLLER_ENABLED) || defined(CONFIG_BT_NIMBLE_TRANSPORT_UART) || \
    defined(CONFIG_BT_NIMBLE_NVS_PERSIST)
#error "Use remote HCI, no local controller, no UART and no NimBLE bond persistence"
#endif

/* No BT MAC overrides. Separately suppress the stock Hosted and IDF MAC logs
 * and packet traces in the C6 image before enabling this path. The firmware
 * number and capability bits cannot verify the logging configuration. */
_Static_assert(sizeof(CONFIG_ESP_HOSTED_HOST_FEAT_BT_MAC) == 1,
               "Leave the Hosted BT MAC override empty");


static bool controller_ack(RpcFeatureCommand command)
{
    if (!link_active()) {
        return false;
    }
    eh_rpc_ctrl_cmd_t *req = eh_rpc_ctrl_cmd_alloc();
    if (!req) {
        return false;
    }
    req->u.feat_ctrl = (eh_rpc_feature_ctrl_t){
        .feature = RPC_FEATURE__Feature_Bluetooth,
        .command = command,
        .option = RPC_FEATURE_OPTION__Feature_Option_None
    };
    eh_rpc_ctrl_cmd_t *reply = exchange(RPC_ID__Req_FeatureControl,
                                        RPC_ID__Resp_FeatureControl, req);
    if (!reply) {
        return false;
    }
    const eh_rpc_feature_ctrl_t *ack = &reply->u.feat_ctrl;
    const bool matched = ack->feature == RPC_FEATURE__Feature_Bluetooth &&
                         ack->command == command &&
                         ack->option == RPC_FEATURE_OPTION__Feature_Option_None;
    eh_rpc_ctrl_cmd_free(reply);
    return matched;
}


static bool controller_open(void)
{
    /* The worker records ownership before issuing the first RPC. A missing
     * acknowledgement can mean that the remote side already changed state. */
    esp_hosted_bt_host_stack_cfg_t cfg = ESP_HOSTED_BT_HOST_STACK_CONFIG_DEFAULT();
    cfg.bring_up_controller = false;
    return controller_ack(RPC_FEATURE_COMMAND__Feature_Command_BT_Init) &&
           controller_ack(RPC_FEATURE_COMMAND__Feature_Command_BT_Enable) &&
           esp_hosted_bt_host_stack_setup(&cfg) == ESP_OK;
}

static bool controller_close(void)
{
    /* Unregister HCI before the RPCs. Hosted 3.1.0 SDIO dispatches HCI and
     * serial RX on the same task. A later successful RPC also proves progress
     * past any in-flight HCI callback. Teardown suppresses controller errors,
     * so verify both idempotent commands with mandatory acknowledgements.
     * Do not release controller memory irreversibly. */
    if (!link_active()) return false;
    int unbound = esp_hosted_bt_host_stack_teardown();
    bool off = controller_ack(RPC_FEATURE_COMMAND__Feature_Command_BT_Disable);
    bool idle = controller_ack(RPC_FEATURE_COMMAND__Feature_Command_BT_Deinit);
    return unbound == ESP_OK && off && idle && link_active();
}

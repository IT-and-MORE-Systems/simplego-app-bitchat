// SPDX-License-Identifier: AGPL-3.0-only
/* Deliberately incomplete controller model, based on the Step 0 RPC mocks. */
#include "mock_hosted.h"
#include "bc_radio.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

enum fault {
    NORMAL, NO_MEMORY, NO_FIRMWARE_REPLY, VERSION_MISMATCH, CAPS_CHANGED,
    INIT_WRONG_REPLY, ENABLE_NO_REPLY, BIND_FAIL, DISABLE_NO_REPLY,
    DEINIT_NO_REPLY, WRONG_COMMAND, NEGATIVE_STATUS, ROLLBACK_FAIL
};
static enum fault fault;
static unsigned allocated, commands, enabled;
static bool active = true;
static uint8_t chip = EH_PRIV_FIRMWARE_CHIP_ESP32C6;
static const uint8_t hci = ESP_BT_SDIO_SUPPORT | ESP_BLE_ONLY_SUPPORT;
static uint8_t caps = ESP_WLAN_SDIO_SUPPORT | ESP_BT_SDIO_SUPPORT | ESP_BLE_ONLY_SUPPORT;
static uint32_t version = EH_VERSION_VAL(3, 1, 0), ext = ESP_WLAN_SUPPORT;

eh_host_mcu_transport_state_t eh_host_transport_state_get(void)
{
    return active ? EH_HOST_MCU_TRANSPORT_TX_ACTIVE : EH_HOST_MCU_TRANSPORT_INACTIVE;
}
uint8_t eh_host_mcu_transport_get_chip_id(void) { return chip; }
uint8_t eh_host_mcu_transport_get_capabilities(void) { return caps; }
uint32_t eh_host_mcu_transport_get_ext_capabilities(void) { return ext; }
uint32_t eh_host_mcu_transport_get_fw_version(void) { return version; }
bool eh_host_feat_rpc_is_running(void) { return active; }

eh_rpc_ctrl_cmd_t *eh_rpc_ctrl_cmd_alloc(void)
{
    if (fault == NO_MEMORY) return NULL;
    ++allocated;
    return calloc(1, sizeof(eh_rpc_ctrl_cmd_t));
}

void eh_rpc_ctrl_cmd_free(eh_rpc_ctrl_cmd_t *p)
{
    assert(p && allocated);
    --allocated;
    free(p);
}

static bool act(RpcFeatureCommand command, eh_rpc_ctrl_cmd_t *reply)
{
    ++commands;
    switch (command) {
    case RPC_FEATURE_COMMAND__Feature_Command_BT_Init:
        if (fault == INIT_WRONG_REPLY) reply->msg_id = RPC_ID__Resp_GetCoprocessorFwVersion;
        return true;
    case RPC_FEATURE_COMMAND__Feature_Command_BT_Enable:
        enabled = 1;  /* Controller can be on even when its reply is lost. */
        return fault != ENABLE_NO_REPLY && fault != ROLLBACK_FAIL;
    case RPC_FEATURE_COMMAND__Feature_Command_BT_Disable:
        enabled = 0;
        if (fault == WRONG_COMMAND)
            reply->u.feat_ctrl.command = RPC_FEATURE_COMMAND__Feature_Command_BT_Init;
        return fault != DISABLE_NO_REPLY;
    case RPC_FEATURE_COMMAND__Feature_Command_BT_Deinit:
        if (fault == NEGATIVE_STATUS) reply->resp_event_status = -1;
        return fault != DEINIT_NO_REPLY && fault != ROLLBACK_FAIL;
    default:
        abort();
    }
}

int eh_host_feat_rpc_request_sync(int32_t operation, void *request, void **out)
{
    eh_rpc_ctrl_cmd_t *req = request, *reply = eh_rpc_ctrl_cmd_alloc();
    assert(active && req && reply && req->rsp_timeout_ms && req->rsp_timeout_ms <= 5000);
    bool received;
    if (operation == RPC_ID__Req_GetCoprocessorFwVersion) {
        reply->msg_id = RPC_ID__Resp_GetCoprocessorFwVersion;
        reply->u.fw_version.chip_id = chip;
        reply->u.fw_version.major = EH_VERSION_MAJOR(version);
        reply->u.fw_version.minor = EH_VERSION_MINOR(version);
        reply->u.fw_version.patch = EH_VERSION_PATCH(version) + (fault == VERSION_MISMATCH);
        if (fault == CAPS_CHANGED) caps ^= ESP_BT_SDIO_SUPPORT;
        received = fault != NO_FIRMWARE_REPLY;
    } else {
        assert(operation == RPC_ID__Req_FeatureControl);
        assert(req->u.feat_ctrl.feature == RPC_FEATURE__Feature_Bluetooth);
        assert(req->u.feat_ctrl.option == RPC_FEATURE_OPTION__Feature_Option_None);
        reply->msg_id = RPC_ID__Resp_FeatureControl;
        reply->u.feat_ctrl = req->u.feat_ctrl;
        received = act(req->u.feat_ctrl.command, reply);
    }
    eh_rpc_ctrl_cmd_free(req);
    if (!received) eh_rpc_ctrl_cmd_free(reply);
    *out = received ? reply : NULL;
    return received ? 0 : -1;
}

static unsigned binds, unbinds;

esp_err_t esp_hosted_bt_host_stack_setup(esp_hosted_bt_host_stack_cfg_t *cfg)
{
    assert(enabled && cfg && !cfg->bring_up_controller);
    assert(cfg->stack == ESP_HOSTED_BT_HOST_STACK_NIMBLE);
    ++binds;
    return fault == BIND_FAIL ? -1 : ESP_OK;
}

esp_err_t esp_hosted_bt_host_stack_teardown(void)
{
    ++unbinds;
    return ESP_OK;  /* Deliberately cannot establish that the CP stopped. */
}

void test_hosted(bc_radio_rx_t rx, void *owner)
{
    bc_radio_t r = {0};
    bc_radio_view_t view;
    assert(!allocated && !enabled && binds >= 100 && unbinds >= 100);
    unsigned before = commands;
    caps ^= hci;
    assert(!bc_radio_start(&r, SGBC_POWER_LOW, rx, owner) && bc_radio_stop(&r));
    caps ^= hci;
    active = false;
    assert(!bc_radio_start(&r, SGBC_POWER_LOW, rx, owner) && bc_radio_stop(&r));
    active = true;
    --version;
    assert(!bc_radio_start(&r, SGBC_POWER_LOW, rx, owner) && bc_radio_stop(&r));
    ++version;
    for (fault = NO_MEMORY; fault <= CAPS_CHANGED; ++fault) {
        assert(!bc_radio_start(&r, SGBC_POWER_LOW, rx, owner) && bc_radio_stop(&r));
        if (fault == CAPS_CHANGED) caps ^= ESP_BT_SDIO_SUPPORT;
        assert(!allocated && !enabled && commands == before);
    }
    for (fault = INIT_WRONG_REPLY; fault <= BIND_FAIL; ++fault) {
        assert(!bc_radio_start(&r, SGBC_POWER_LOW, rx, owner) && bc_radio_stop(&r));
        assert(!enabled && !allocated);
    }
    for (enum fault f = DISABLE_NO_REPLY; f <= NEGATIVE_STATUS; ++f) {
        fault = NORMAL;
        assert(bc_radio_start(&r, SGBC_POWER_LOW, rx, owner) && enabled);
        fault = f;
        assert(!bc_radio_stop(&r) && !allocated);
        fault = NORMAL;
        assert(!bc_radio_start(&r, SGBC_POWER_LOW, rx, owner));
        assert(bc_radio_stop(&r) && !allocated && !enabled);
    }
    fault = ROLLBACK_FAIL;
    assert(!bc_radio_start(&r, SGBC_POWER_LOW, rx, owner));
    assert(!bc_radio_stop(&r) && !allocated);
    fault = NORMAL;
    assert(bc_radio_stop(&r) && !allocated && !enabled);

    /* A lost shared link requires retry. No transport reset or Wi-Fi calls
     * are linked into this harness. Controller release needs both ACKs. */
    assert(bc_radio_start(&r, SGBC_POWER_LOW, rx, owner) && enabled);
    active = false;
    assert(!bc_radio_poll(&r, &view) && !bc_radio_stop(&r) && enabled);
    active = true;
    assert(bc_radio_stop(&r) && !allocated && !enabled);
}

// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
/* Test doubles adapted from the SimpleGo Step 0 control test.
 * Only these fields and operations are exercised. No ABI assumptions. */
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#define PROJECT_VERSION_MAJOR_1 3
#define PROJECT_VERSION_MINOR_1 1
#define PROJECT_VERSION_PATCH_1 0
#define EH_VERSION_VAL(a,b,c) (65536u * (a) + 256u * (b) + (c))
#define EH_VERSION_MAJOR(x) ((unsigned)(((x) / 65536u) % 256u))
#define EH_VERSION_MINOR(x) ((unsigned)(((x) / 256u) % 256u))
#define EH_VERSION_PATCH(x) ((unsigned)((x) % 256u))
#define EH_VERSION_PRINTF_FMT "%u.%u.%u"
#define EH_VERSION_PRINTF_ARGS(x) EH_VERSION_MAJOR(x), EH_VERSION_MINOR(x), EH_VERSION_PATCH(x)

enum {
    ESP_WLAN_SDIO_SUPPORT = 1, ESP_BT_UART_SUPPORT = 2,
    ESP_BT_SDIO_SUPPORT = 4, ESP_BLE_ONLY_SUPPORT = 8,
    ESP_BR_EDR_ONLY_SUPPORT = 16, ESP_WLAN_SPI_SUPPORT = 32, ESP_BT_SPI_SUPPORT = 64,
    ESP_WLAN_SUPPORT = 16, ESP_WLAN_UART_SUPPORT = 256, EH_EXT_CAP_BT_INTERFACE = 8192,
    EH_PRIV_FIRMWARE_CHIP_ESP32C6 = 13
};
typedef enum {
    EH_HOST_MCU_TRANSPORT_INACTIVE, EH_HOST_MCU_TRANSPORT_TX_ACTIVE
} eh_host_mcu_transport_state_t;
eh_host_mcu_transport_state_t eh_host_transport_state_get(void);
uint8_t eh_host_mcu_transport_get_chip_id(void);
uint8_t eh_host_mcu_transport_get_capabilities(void);
uint32_t eh_host_mcu_transport_get_ext_capabilities(void);
uint32_t eh_host_mcu_transport_get_fw_version(void);
bool eh_host_feat_rpc_is_running(void);

enum {
    RPC_ID__Req_GetCoprocessorFwVersion, RPC_ID__Resp_GetCoprocessorFwVersion,
    RPC_ID__Req_FeatureControl, RPC_ID__Resp_FeatureControl,
    RPC_FEATURE__Feature_Bluetooth, RPC_FEATURE_OPTION__Feature_Option_None = 0
};
typedef enum {
    RPC_FEATURE_COMMAND__Feature_Command_None,
    RPC_FEATURE_COMMAND__Feature_Command_BT_Init,
    RPC_FEATURE_COMMAND__Feature_Command_BT_Deinit,
    RPC_FEATURE_COMMAND__Feature_Command_BT_Enable,
    RPC_FEATURE_COMMAND__Feature_Command_BT_Disable
} RpcFeatureCommand;
typedef struct { uint32_t chip_id, major, minor, patch; } eh_rpc_fw_version_t;
typedef struct { int feature, option; RpcFeatureCommand command; } eh_rpc_feature_ctrl_t;
typedef struct {
    int32_t msg_id, resp_event_status;
    uint32_t rsp_timeout_ms;
    union {
        eh_rpc_fw_version_t fw_version;
        eh_rpc_feature_ctrl_t feat_ctrl;
    } u;
} eh_rpc_ctrl_cmd_t;
eh_rpc_ctrl_cmd_t *eh_rpc_ctrl_cmd_alloc(void);
void eh_rpc_ctrl_cmd_free(eh_rpc_ctrl_cmd_t *p);
int eh_host_feat_rpc_request_sync(int32_t operation, void *request, void **out);

enum { ESP_HOSTED_BT_HOST_STACK_NIMBLE = 1 };
typedef struct { int stack; bool bring_up_controller; } esp_hosted_bt_host_stack_cfg_t;
#define ESP_HOSTED_BT_HOST_STACK_CONFIG_DEFAULT() \
    ((esp_hosted_bt_host_stack_cfg_t){ESP_HOSTED_BT_HOST_STACK_NIMBLE, true})
esp_err_t esp_hosted_bt_host_stack_setup(esp_hosted_bt_host_stack_cfg_t *cfg);
esp_err_t esp_hosted_bt_host_stack_teardown(void);

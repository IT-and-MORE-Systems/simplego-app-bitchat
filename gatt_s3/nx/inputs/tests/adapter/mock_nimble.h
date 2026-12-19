// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
/* Minimal declaration set for the adapter behavior harness. Sizes and
 * numeric values are private to the harness. Not an SDK or ABI substitute. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include "sdkconfig.h"
#include "esp_err.h"

void sodium_memzero(void *, size_t);
int sodium_memcmp(const void *, const void *, size_t);

typedef struct { uint8_t type; } ble_uuid_t;
typedef struct { ble_uuid_t u; uint8_t value[16]; } ble_uuid128_t;
typedef struct { ble_uuid_t u; uint16_t value; } ble_uuid16_t;
typedef union { ble_uuid_t u; ble_uuid128_t u128; ble_uuid16_t u16; } ble_uuid_any_t;
#define BLE_UUID128_INIT(...) { {128}, {__VA_ARGS__} }
#define BLE_UUID16_INIT(n) { {16}, (n) }
typedef struct { uint8_t type; uint8_t val[6]; } ble_addr_t;
uint16_t ble_uuid_u16(const ble_uuid_t *);
int ble_uuid_cmp(const ble_uuid_t *, const ble_uuid_t *);

struct ble_npl_event {
    void (*fn)(struct ble_npl_event *);
    void *arg;
    bool queued;
};
struct ble_npl_eventq { struct ble_npl_event *next; };
void ble_npl_event_init(struct ble_npl_event *, void (*)(struct ble_npl_event *), void *);
void ble_npl_event_deinit(struct ble_npl_event *);
void ble_npl_eventq_put(struct ble_npl_eventq *, struct ble_npl_event *);
struct ble_npl_eventq *nimble_port_get_dflt_eventq(void);
int64_t esp_timer_get_time(void);
#define pdMS_TO_TICKS(v) (v)
#define portMAX_DELAY UINT32_MAX
void vTaskDelay(uint32_t);
esp_err_t esp_nimble_enable(void (*)(void *));
esp_err_t esp_nimble_disable(void);
esp_err_t nimble_port_init(void);
esp_err_t nimble_port_deinit(void);
void nimble_port_run(void);
int nimble_port_stop(void);

struct os_mbuf { uint16_t len; uint8_t data[513]; };
#define OS_MBUF_PKTLEN(m) ((m)->len)
int ble_hs_mbuf_to_flat(const struct os_mbuf *, void *, uint16_t, uint16_t *);
struct os_mbuf *ble_hs_mbuf_from_flat(const void *, uint16_t);
enum {
    BLE_HS_ENOMEM = 1, BLE_HS_EDONE, BLE_HS_EBUSY, BLE_HS_EAGAIN, BLE_HS_EALREADY, BLE_HS_ETIMEOUT, BLE_HS_ENOTCONN,
    BLE_ATT_ERR_UNLIKELY, BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN,
    BLE_ATT_ERR_INVALID_OFFSET, BLE_ATT_ERR_WRITE_NOT_PERMITTED,
    BLE_ATT_ERR_INSUFFICIENT_RES, BLE_ERR_REM_USER_CONN_TERM,
    BLE_GATT_ACCESS_OP_READ_CHR, BLE_GATT_ACCESS_OP_WRITE_CHR,
    BLE_GATT_SVC_TYPE_PRIMARY, BLE_GAP_CONN_MODE_UND, BLE_GAP_DISC_MODE_GEN,
    BLE_GAP_EVENT_CONNECT, BLE_GAP_EVENT_DISCONNECT, BLE_GAP_EVENT_DISC,
    BLE_GAP_EVENT_ADV_COMPLETE, BLE_GAP_EVENT_DISC_COMPLETE,
    BLE_GAP_EVENT_NOTIFY_TX, BLE_GAP_EVENT_SUBSCRIBE, BLE_GAP_EVENT_NOTIFY_RX, BLE_GAP_EVENT_MTU,
    BLE_GAP_ROLE_MASTER, BLE_GAP_ROLE_SLAVE, BLE_HCI_ADV_RPT_EVTYPE_ADV_IND
};
#define BLE_HS_FOREVER INT32_MAX
#define BLE_GATT_CHR_F_READ 1
#define BLE_GATT_CHR_F_WRITE 2
#define BLE_GATT_CHR_F_WRITE_NO_RSP 4
#define BLE_GATT_CHR_F_NOTIFY 8
#define BLE_GATT_CHR_PROP_NOTIFY 16
#define BLE_GATT_CHR_PROP_WRITE_NO_RSP 4
#define BLE_HS_ADV_F_DISC_GEN 2
#define BLE_HS_ADV_F_BREDR_UNSUP 4
#define BLE_HS_CONN_HANDLE_NONE UINT16_MAX

struct ble_gatt_access_ctxt { uint8_t op; struct os_mbuf *om; uint16_t offset; };
struct ble_gatt_chr_def {
    const ble_uuid_t *uuid;
    int (*access_cb)(uint16_t, uint16_t, struct ble_gatt_access_ctxt *, void *);
    uint16_t *val_handle;
    uint16_t flags;
    void *arg;
};
struct ble_gatt_svc_def {
    uint8_t type;
    const ble_uuid_t *uuid;
    const struct ble_gatt_chr_def *characteristics;
};
struct ble_gatt_error { uint16_t status; };
struct ble_gatt_attr { uint16_t handle; };
struct ble_gatt_svc { uint16_t start_handle, end_handle; ble_uuid_any_t uuid; };
struct ble_gatt_dsc { uint16_t handle; ble_uuid_any_t uuid; };
struct ble_gatt_chr {
    uint16_t def_handle, val_handle;
    uint8_t properties;
    ble_uuid_any_t uuid;
};
typedef int ble_gatt_mtu_fn(uint16_t, const struct ble_gatt_error *, uint16_t, void *);
typedef int ble_gatt_svc_fn(uint16_t, const struct ble_gatt_error *,
                           const struct ble_gatt_svc *, void *);
typedef int ble_gatt_chr_fn(uint16_t, const struct ble_gatt_error *,
                           const struct ble_gatt_chr *, void *);
typedef int ble_gatt_dsc_fn(uint16_t, const struct ble_gatt_error *, uint16_t,
                           const struct ble_gatt_dsc *, void *);
typedef int ble_gatt_attr_fn(uint16_t, const struct ble_gatt_error *,
                            struct ble_gatt_attr *, void *);
int ble_gattc_exchange_mtu(uint16_t, ble_gatt_mtu_fn *, void *);
int ble_gattc_disc_svc_by_uuid(uint16_t, const ble_uuid_t *, ble_gatt_svc_fn *, void *);
int ble_gattc_disc_all_chrs(uint16_t, uint16_t, uint16_t, ble_gatt_chr_fn *, void *);
int ble_gattc_disc_all_dscs(uint16_t, uint16_t, uint16_t, ble_gatt_dsc_fn *, void *);
int ble_gattc_write_flat(uint16_t, uint16_t, const void *, uint16_t, ble_gatt_attr_fn *, void *);
int ble_gattc_write_no_rsp_flat(uint16_t, uint16_t, const void *, uint16_t);
int ble_gatts_notify_custom(uint16_t, uint16_t, struct os_mbuf *);
int ble_gatts_count_cfg(const struct ble_gatt_svc_def *);
int ble_gatts_add_svcs(const struct ble_gatt_svc_def *);
uint16_t ble_att_mtu(uint16_t);

struct ble_hs_cfg { void (*sync_cb)(void); void (*reset_cb)(int); };
extern struct ble_hs_cfg ble_hs_cfg;
void ble_svc_gap_init(void);
void ble_svc_gatt_init(void);
int ble_svc_gap_device_name_set(const char *);
int ble_hs_util_ensure_addr(int);
int ble_hs_id_infer_auto(int, uint8_t *);
int ble_hs_is_enabled(void);

struct ble_hs_adv_fields {
    uint8_t flags, num_uuids128, uuids128_is_complete;
    const ble_uuid128_t *uuids128;
    const uint8_t *name, *svc_data_uuid128, *mfg_data;
};
struct ble_gap_disc_params { uint16_t itvl, window; uint8_t passive, filter_duplicates; };
struct ble_gap_adv_params { uint16_t itvl_min, itvl_max; uint8_t conn_mode, disc_mode; };
struct ble_gap_conn_desc { ble_addr_t peer_ota_addr; uint16_t conn_handle; uint8_t role; };
struct ble_gap_disc_desc {
    const uint8_t *data;
    uint8_t length_data, event_type;
    ble_addr_t addr;
};
struct ble_gap_event {
    uint8_t type;
    union {
        struct ble_gap_disc_desc disc;
        struct { uint16_t conn_handle; int status; } connect;
        struct { struct ble_gap_conn_desc conn; int reason; } disconnect;
        struct { uint16_t conn_handle, attr_handle; uint8_t cur_notify; } subscribe;
        struct { uint16_t conn_handle, attr_handle; struct os_mbuf *om; } notify_rx;
        struct { uint16_t conn_handle, attr_handle; int status; int indication; } notify_tx;
        struct { uint16_t conn_handle, value; } mtu;
    };
};
typedef int ble_gap_event_fn(struct ble_gap_event *, void *);
int ble_gap_disc(uint8_t, int32_t, const struct ble_gap_disc_params *, ble_gap_event_fn *, void *);
int ble_gap_adv_set_fields(const struct ble_hs_adv_fields *);
int ble_gap_adv_start(uint8_t, const ble_addr_t *, int32_t, const struct ble_gap_adv_params *,
                      ble_gap_event_fn *, void *);
int ble_gap_connect(uint8_t, const ble_addr_t *, int32_t, const void *, ble_gap_event_fn *, void *);
int ble_gap_conn_find(uint16_t, struct ble_gap_conn_desc *);
int ble_gap_terminate(uint16_t, uint8_t);
int ble_gap_disc_active(void);
int ble_gap_adv_active(void);
int ble_gap_conn_active(void);
int ble_gap_disc_cancel(void);
int ble_gap_conn_cancel(void);
int ble_gap_adv_stop(void);

int ble_gattc_disc_all_svcs(uint16_t, ble_gatt_svc_fn *, void *);

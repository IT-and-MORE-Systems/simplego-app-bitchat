// SPDX-License-Identifier: AGPL-3.0-only
/* Deterministic host and worker turns drive the public radio entry points.
 * Every gap callback is installed by the production adapter. All frames,
 * handles and times are synthetic. No secrets or data values are printed. */
#include "bc_radio.h"
#include "bc_diag.h"
#include "mock_nimble.h"
#include <assert.h>
#include <stdio.h>
#include <setjmp.h>
#include <stdlib.h>

enum { CENTRAL = 0, PERIPHERAL = 1, SPARE = 2,
       OUR_VALUE = 9, BEGIN = 21, LAST = 35, VALUE = 24, CCCD = 26 };
enum failure {
    NONE, INIT, COUNT, ADD, ENABLE, ADDRESS, ADVERTISE, DISCOVER, STOP, DISABLE, DEINIT,
    MB_MISSING, MB_BUSY, WRITE_BUSY, MTU_ALREADY, MTU_BUSY, CCCD_BUSY, DEFER_CCCD, NO_SERVICE
};
static enum failure failure;
static int64_t micros = 30000000;
static struct ble_npl_eventq queue;
struct ble_hs_cfg ble_hs_cfg;
static struct {
    bool initialized, enabled, scanning, advertising, linking;
    unsigned disconnected, rejected, written, notified, received, connected, subscriptions;
    unsigned alloc;
    uint16_t mtu[3];
    struct ble_gap_conn_desc desc[3];
    ble_gap_event_fn *adv_cb, *disc_cb, *connect_cb;
    void *adv_arg, *disc_arg, *connect_arg;
    void (*task)(void *);
    const struct ble_gatt_svc_def *svc;
    const struct ble_gatt_chr_def *chr;
    struct ble_hs_adv_fields fields;
    uint8_t expected[512];
    uint16_t expected_n;
    uint32_t received_generation;
    unsigned received_slot;
    bool reject;
} host;
static struct {
    uint16_t conn;
    void *arg;
    ble_gatt_mtu_fn *mtu;
    ble_gatt_svc_fn *svc;
    ble_gatt_chr_fn *chr;
    ble_gatt_dsc_fn *dsc;
    ble_gatt_attr_fn *attr;
} gatt;
static jmp_buf parked;
static bool exiting, delayed_pump;
static unsigned groups;

static void pump(void)
{
    struct ble_npl_event *ev = queue.next;
    if (!ev || delayed_pump) return;
    assert(ev->queued && ev->fn);
    ev->queued = false;
    queue.next = NULL;
    ev->fn(ev);
}

int64_t esp_timer_get_time(void) { return micros; }
void vTaskDelay(uint32_t ticks)
{
    if (exiting && ticks == portMAX_DELAY) longjmp(parked, 1);
    micros += (int64_t)ticks * 1000;
    pump();
}
void ble_npl_event_init(struct ble_npl_event *ev, void (*fn)(struct ble_npl_event *), void *arg)
{
    assert(ev && fn);
    *ev = (struct ble_npl_event){.fn = fn, .arg = arg};
}
void ble_npl_event_deinit(struct ble_npl_event *ev)
{
    assert(ev && ev->fn && !ev->queued && !queue.next);
    ev->fn = NULL;
}
struct ble_npl_eventq *nimble_port_get_dflt_eventq(void) { return &queue; }
void ble_npl_eventq_put(struct ble_npl_eventq *q, struct ble_npl_event *ev)
{
    assert(q == &queue && ev->fn && (!q->next || q->next == ev));
    q->next = ev;
    ev->queued = true;
}

esp_err_t nimble_port_init(void)
{
    assert(!host.initialized && !host.enabled && !host.alloc && !queue.next);
    if (failure == INIT) return -1;
    memset(&host, 0, sizeof host);
    memset(&gatt, 0, sizeof gatt);
    memset(&ble_hs_cfg, 0, sizeof ble_hs_cfg);
    host.initialized = true;
    return ESP_OK;
}
esp_err_t nimble_port_deinit(void)
{
    assert(!host.enabled && host.initialized && !host.alloc && !queue.next);
    if (failure == DEINIT) return -1;
    host.initialized = false;
    return ESP_OK;
}
esp_err_t esp_nimble_enable(void (*run)(void *))
{
    assert(host.initialized && !host.enabled && run && host.svc && host.chr);
    if (failure == ENABLE) return -1;
    host.task = run;
    host.enabled = true;
    return ESP_OK;
}
int ble_hs_is_enabled(void) { return host.enabled; }
/* The simulated host loop returns exactly once after the mock port stops.
 * Its infinite parked task is then modelled by a jump to the coordinator. */
void nimble_port_run(void) { assert(exiting); }
int nimble_port_stop(void)
{
    assert(host.enabled && host.task);
    if (failure == STOP) return BLE_HS_EBUSY;
    exiting = true;
    if (!setjmp(parked)) host.task(NULL);
    exiting = false;
    host.task = NULL;
    host.enabled = false;
    return 0;
}
esp_err_t esp_nimble_disable(void)
{
    assert(host.initialized && !host.enabled && !host.task);
    return failure == DISABLE ? -1 : ESP_OK;
}
int ble_hs_util_ensure_addr(int pref) { (void)pref; return failure == ADDRESS; }
int ble_hs_id_infer_auto(int pref, uint8_t *type) { (void)pref; *type = 0; return 0; }
void ble_svc_gap_init(void) { assert(host.initialized); }
void ble_svc_gatt_init(void) { assert(host.initialized); }
int ble_svc_gap_device_name_set(const char *s) { assert(s && !*s); return 0; }
int ble_gatts_count_cfg(const struct ble_gatt_svc_def *s)
{
    assert(s && s->type == BLE_GATT_SVC_TYPE_PRIMARY && !s[1].type);
    return failure == COUNT;
}
int ble_gatts_add_svcs(const struct ble_gatt_svc_def *s)
{
    if (failure == ADD) return -1;
    host.svc = s;
    host.chr = s->characteristics;
    const unsigned flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE |
                           BLE_GATT_CHR_F_WRITE_NO_RSP | BLE_GATT_CHR_F_NOTIFY;
    assert(host.chr->flags == flags && host.chr->access_cb && !host.chr[1].uuid);
    *host.chr->val_handle = OUR_VALUE;
    return 0;
}
uint16_t ble_uuid_u16(const ble_uuid_t *u)
{
    return u && u->type == 16 ? ((const ble_uuid16_t *)u)->value : 0;
}
int ble_uuid_cmp(const ble_uuid_t *a, const ble_uuid_t *b)
{
    if (a->type != b->type) return 1;
    if (a->type == 16) return ble_uuid_u16(a) != ble_uuid_u16(b);
    assert(a->type == 128);
    return memcmp(((const ble_uuid128_t *)a)->value, ((const ble_uuid128_t *)b)->value, 16);
}

int ble_gap_adv_set_fields(const struct ble_hs_adv_fields *f)
{
    assert(f && !f->name && !f->svc_data_uuid128 && !f->mfg_data);
    assert(f->num_uuids128 == 1 && f->uuids128 && f->uuids128_is_complete);
    assert(!ble_uuid_cmp(&f->uuids128->u, host.svc->uuid));
    host.fields = *f;
    return 0;
}
int ble_gap_adv_start(uint8_t own, const ble_addr_t *direct, int32_t duration,
                      const struct ble_gap_adv_params *p, ble_gap_event_fn *cb, void *arg)
{
    (void)own; (void)duration;
    assert(!direct && p->conn_mode == BLE_GAP_CONN_MODE_UND && p->itvl_min <= p->itvl_max);
    if (failure == ADVERTISE) return BLE_HS_EBUSY;
    host.advertising = true;
    host.adv_cb = cb;
    host.adv_arg = arg;
    return 0;
}
int ble_gap_disc(uint8_t own, int32_t duration, const struct ble_gap_disc_params *p,
                 ble_gap_event_fn *cb, void *arg)
{
    (void)own; (void)duration;
    assert(p->window && p->window <= p->itvl);
    if (failure == DISCOVER) return BLE_HS_EBUSY;
    host.scanning = true;
    host.disc_cb = cb;
    host.disc_arg = arg;
    return 0;
}
int ble_gap_connect(uint8_t own, const ble_addr_t *peer, int32_t timeout, const void *params,
                    ble_gap_event_fn *cb, void *arg)
{
    (void)own; (void)params;
    assert(peer && !host.scanning && !host.linking && timeout > 0);
    host.desc[CENTRAL].peer_ota_addr = *peer;
    host.connect_cb = cb;
    host.connect_arg = arg;
    host.linking = true;
    ++host.connected;
    return 0;
}
int ble_gap_conn_find(uint16_t conn, struct ble_gap_conn_desc *d)
{
    if (conn > 2) return -1;
    *d = host.desc[conn];
    return 0;
}
int ble_gap_terminate(uint16_t conn, uint8_t why)
{
    (void)conn; assert(why == BLE_ERR_REM_USER_CONN_TERM);
    ++host.disconnected;
    return 0;
}
int ble_gap_disc_active(void) { return host.scanning; }
int ble_gap_adv_active(void) { return host.advertising; }
int ble_gap_conn_active(void) { return host.linking; }
int ble_gap_disc_cancel(void) { host.scanning = false; return 0; }
int ble_gap_adv_stop(void) { host.advertising = false; return 0; }
int ble_gap_conn_cancel(void) { host.linking = false; return 0; }
uint16_t ble_att_mtu(uint16_t conn) { assert(conn < 3); return host.mtu[conn]; }

int ble_gattc_exchange_mtu(uint16_t conn, ble_gatt_mtu_fn *cb, void *arg)
{
    if (failure==MTU_ALREADY) return BLE_HS_EALREADY;
    if (failure==MTU_BUSY) return BLE_HS_EBUSY;
    gatt.mtu = cb; gatt.arg = arg; gatt.conn = conn; return 0;
}
int ble_gattc_disc_svc_by_uuid(uint16_t conn, const ble_uuid_t *uuid,
                              ble_gatt_svc_fn *cb, void *arg)
{
    assert(!ble_uuid_cmp(uuid, host.svc->uuid));
    gatt.svc = cb; gatt.arg = arg; gatt.conn = conn; return 0;
}
static unsigned walks;
int ble_gattc_disc_all_svcs(uint16_t conn, ble_gatt_svc_fn *cb, void *arg)
{
    ++walks;
    gatt.svc=cb; gatt.arg=arg; gatt.conn=conn;
    return 0;
}
int ble_gattc_disc_all_chrs(uint16_t conn, uint16_t start, uint16_t end,
                           ble_gatt_chr_fn *cb, void *arg)
{
    assert(start == BEGIN && end == LAST);
    gatt.chr = cb; gatt.arg = arg; gatt.conn = conn; return 0;
}
int ble_gattc_disc_all_dscs(uint16_t conn, uint16_t start, uint16_t end,
                           ble_gatt_dsc_fn *cb, void *arg)
{
    assert(start == VALUE && end == CCCD);
    gatt.dsc = cb; gatt.arg = arg; gatt.conn = conn; return 0;
}
int ble_gattc_write_flat(uint16_t conn, uint16_t handle, const void *p, uint16_t len,
                         ble_gatt_attr_fn *cb, void *arg)
{
    assert(conn == CENTRAL && handle == CCCD && len == 2 && !memcmp(p, "\1\0", 2));
    if (failure==CCCD_BUSY) return BLE_HS_ENOMEM;
    gatt.attr = cb; gatt.arg = arg; gatt.conn = conn;
    ++host.subscriptions;
    return 0;
}
struct os_mbuf *ble_hs_mbuf_from_flat(const void *p, uint16_t len)
{
    if (failure == MB_MISSING) return NULL;
    struct os_mbuf *m = calloc(1, sizeof *m);
    assert(m && len <= 512 && p);
    m->len = len;
    memcpy(m->data, p, len);
    ++host.alloc;
    return m;
}
int ble_hs_mbuf_to_flat(const struct os_mbuf *m, void *dst, uint16_t cap, uint16_t *n)
{
    if (!m || m->len > cap || m->len > sizeof m->data) return -1;
    memcpy(dst, m->data, m->len);
    *n = m->len;
    return 0;
}
int ble_gattc_write_no_rsp_flat(uint16_t conn, uint16_t handle, const void *p, uint16_t len)
{
    assert(conn == CENTRAL && handle == VALUE && len == host.expected_n);
    assert(!memcmp(p, host.expected, len));
    if (failure == WRITE_BUSY) return BLE_HS_EBUSY;
    ++host.written;
    return 0;
}
int ble_gatts_notify_custom(uint16_t conn, uint16_t handle, struct os_mbuf *m)
{
    assert(host.alloc && conn == PERIPHERAL && handle == OUR_VALUE);
    assert(m->len == host.expected_n && !memcmp(m->data, host.expected, m->len));
    free(m);
    --host.alloc;
    if (failure == MB_BUSY) return BLE_HS_EBUSY;
    ++host.notified;
    return 0;
}

static bc_radio_t radio;
static bc_radio_view_t view;
static bool offer(void *ctx, unsigned slot, uint32_t gen, const uint8_t *p, size_t n)
{
    assert(ctx == &host && slot < BC_RADIO_LINKS && gen);
    if (host.reject) { ++host.rejected; return false; }
    assert(n == host.expected_n && !memcmp(p, host.expected, n));
    host.received_generation = gen;
    host.received_slot = slot;
    ++host.received;
    return true;
}
static void step(unsigned ms)
{
    micros += (int64_t)ms * 1000;
    assert(bc_radio_poll(&radio, &view));
    pump();
    assert(bc_radio_poll(&radio, &view));
    pump();
}
static void prepare(sgbc_power_t profile)
{
    static const ble_uuid128_t service = BLE_UUID128_INIT(
        0x5c,0x4b,0x3a,0x2c,0x1d,0x8e,0x3f,0x9b,0x5a,0x4c,0x9e,0x4a,0x2d,0x5e,0x7b,0xf4);
    static const ble_uuid128_t io = BLE_UUID128_INIT(
        0x5d,0x4c,0x3b,0x2a,0x1f,0x0e,0x9d,0x8c,0x5b,0x4a,0xf6,0xe5,0xd4,0xc3,0xb2,0xa1);
    memset(&radio, 0, sizeof radio);
    assert(bc_radio_start(&radio, profile, offer, &host));
    assert(!ble_uuid_cmp(host.svc->uuid, &service.u) && !ble_uuid_cmp(host.chr->uuid, &io.u));
    assert(ble_hs_cfg.sync_cb && ble_hs_cfg.reset_cb);
}
static void start(sgbc_power_t profile)
{
    prepare(profile);
    ble_hs_cfg.sync_cb();
    step(1000);
    assert(view.ready && host.advertising && host.scanning);
    for (size_t i = 0; i < BC_RADIO_LINKS; ++i)
        assert(!view.link[i].generation && !view.link[i].budget);
}
static void stop(void)
{
    assert(bc_radio_stop(&radio));
    assert(!host.initialized && !host.enabled && !host.task && !host.alloc && !queue.next);
    for (size_t i = 0; i < BC_RADIO_BYTES; ++i) assert(!radio.data[i]);
}
static void advert(bool valid)
{
    assert(host.scanning);
    uint8_t bytes[21] = {2,1,6,17,7};
    memcpy(bytes+5, host.fields.uuids128->value, 16);
    struct ble_gap_event ev = {.type = BLE_GAP_EVENT_DISC,
        .disc = {.data = bytes, .length_data = sizeof bytes, .event_type = BLE_HCI_ADV_RPT_EVTYPE_ADV_IND}};
    ev.disc.addr.val[0] = 1;
    if (!valid) ev.disc.length_data--;
    assert(!host.disc_cb(&ev, host.disc_arg));
}
static void connect_peer(uint16_t h, uint16_t mtu)
{
    assert(h < 3);
    struct ble_gap_event ev = {.type = BLE_GAP_EVENT_CONNECT, .connect = {.conn_handle = h}};
    struct ble_gap_conn_desc *d = &host.desc[h];
    d->role = h == CENTRAL ? BLE_GAP_ROLE_MASTER : BLE_GAP_ROLE_SLAVE;
    d->conn_handle = h;
    d->peer_ota_addr.val[0] = (uint8_t)(h+1);
    host.mtu[h] = mtu;
    if (h == CENTRAL) {
        assert(host.linking);
        host.linking = false;
        assert(!host.connect_cb(&ev, host.connect_arg));
    } else {
        assert(host.advertising);
        host.advertising = false;
        assert(!host.adv_cb(&ev, host.adv_arg));
    }
}
static void subscribe(uint16_t h, bool on)
{
    struct ble_gap_event ev = {.type = BLE_GAP_EVENT_SUBSCRIBE,
        .subscribe = {.conn_handle = h, .attr_handle = OUR_VALUE, .cur_notify = on}};
    assert(!host.adv_cb(&ev, host.adv_arg));
}
static void mtu(uint16_t h, uint16_t value)
{
    host.mtu[h] = value;
    struct ble_gap_event ev = {.type = BLE_GAP_EVENT_MTU,
        .mtu = {.conn_handle = h, .value = value}};
    assert(!host.adv_cb(&ev, host.adv_arg));
}
static void disconnect_peer(uint16_t h)
{
    struct ble_gap_event ev = {.type = BLE_GAP_EVENT_DISCONNECT, .disconnect = {.conn = host.desc[h]}};
    if (h == CENTRAL) assert(!host.connect_cb(&ev, host.connect_arg));
    else assert(!host.adv_cb(&ev, host.adv_arg));
}
static const struct ble_gatt_error success = {0}, done = {BLE_HS_EDONE};
static void discover(bool bad_chr)
{
    assert(gatt.conn == CENTRAL && gatt.mtu);
    struct ble_gatt_svc svc = {.start_handle = BEGIN, .end_handle = LAST};
    svc.uuid.u128 = *(const ble_uuid128_t *)host.svc->uuid;
    gatt.mtu(CENTRAL, &success, host.mtu[CENTRAL], gatt.arg);
    assert(gatt.svc);
    gatt.svc(CENTRAL, &success, &svc, gatt.arg);
    gatt.svc(CENTRAL, &done, NULL, gatt.arg);
    assert(gatt.chr);
    struct ble_gatt_chr chr = {.def_handle = VALUE-1, .val_handle = VALUE,
        .properties = BLE_GATT_CHR_PROP_NOTIFY | BLE_GATT_CHR_PROP_WRITE_NO_RSP};
    chr.uuid.u128 = *(const ble_uuid128_t *)host.chr->uuid;
    if (bad_chr) chr.properties = BLE_GATT_CHR_PROP_NOTIFY;
    gatt.chr(CENTRAL, &success, &chr, gatt.arg);
    if (bad_chr) return;
    struct ble_gatt_chr other = {.def_handle = CCCD+1, .val_handle = CCCD+2,
                                .uuid.u16 = BLE_UUID16_INIT(0x2901)};
    gatt.chr(CENTRAL, &success, &other, gatt.arg);
    gatt.chr(CENTRAL, &done, NULL, gatt.arg);
    assert(gatt.dsc);
    struct ble_gatt_dsc dsc = {.handle = CCCD, .uuid.u16 = BLE_UUID16_INIT(0x2902)};
    gatt.dsc(CENTRAL, &success, VALUE, &dsc, gatt.arg);
    gatt.dsc(CENTRAL, &done, VALUE, NULL, gatt.arg);
    if (failure==CCCD_BUSY) return;
    assert(gatt.attr);
    if (failure==DEFER_CCCD) return;
    struct ble_gatt_attr a = {.handle = CCCD};
    gatt.attr(CENTRAL, &success, &a, gatt.arg);
}

static unsigned get_slot(bool central, uint16_t budget)
{
    for (unsigned i = 0; i < BC_RADIO_LINKS; ++i) {
        bc_radio_link_t *p = &view.link[i];
        if (p->generation && p->central == central && p->budget == budget) return i;
    }
    assert(false);
    return 0;
}
static void mutable_copy(unsigned slot, uint16_t n)
{
    uint8_t copy[512];
    host.expected_n = n;
    for (unsigned i = 0; i < n; ++i) host.expected[i] = (uint8_t)(i + n);
    memcpy(copy, host.expected, n);
    assert(bc_radio_send(&radio, slot, view.link[slot].generation, copy, n) == BC_TX_OK);
    sodium_memzero(copy, sizeof copy);
}
static void test_roles(void)
{
    start(SGBC_POWER_BALANCED);
    advert(false);
    assert(host.scanning && !host.linking && !host.connected);
    advert(true);
    assert(host.linking && host.connected == 1);
    connect_peer(CENTRAL, 517);
    discover(false);
    step(100);
    assert(host.subscriptions == 1);
    unsigned a = get_slot(true, 512);
    connect_peer(PERIPHERAL, 247);
    subscribe(PERIPHERAL, true);
    step(100);
    unsigned b = get_slot(false, 244);
    assert(a != b);
    uint32_t ag = view.link[a].generation, bg = view.link[b].generation;
    mutable_copy(a, 512);
    step(50);
    assert(host.written == 1 && !host.notified);
    mutable_copy(b, 244);
    step(50);
    assert(host.written == 1 && host.notified == 1 && !host.alloc);
    assert(bc_radio_send(&radio, b, bg, host.expected, 245) == BC_TX_DROP);
    assert(bc_radio_send(&radio, a, ag, host.expected, 513) == BC_TX_DROP);
    assert(bc_radio_send(&radio, a, ag, host.expected, 0) == BC_TX_DROP);
    assert(bc_radio_send(&radio, a, ag, NULL, 40) == BC_TX_DROP);
    assert(bc_radio_send(&radio, BC_RADIO_LINKS, ag, host.expected, 40) == BC_TX_DROP);
    struct os_mbuf m = {.len = 244};
    memcpy(m.data, host.expected, m.len);
    struct ble_gap_event rx = {.type = BLE_GAP_EVENT_NOTIFY_RX,
        .notify_rx = {.conn_handle = CENTRAL, .attr_handle = VALUE, .om = &m}};
    host.connect_cb(&rx, host.connect_arg);
    assert(host.received == 1 && host.received_slot == a && host.received_generation == ag);
    rx.notify_rx.attr_handle++;
    host.connect_cb(&rx, host.connect_arg);
    assert(host.received == 1);
    struct ble_gatt_access_ctxt ctx = {.op = BLE_GATT_ACCESS_OP_WRITE_CHR, .om = &m};
    int (*access)(uint16_t, uint16_t, struct ble_gatt_access_ctxt *, void *) = host.chr->access_cb;
    assert(!access(PERIPHERAL, OUR_VALUE, &ctx, NULL));
    assert(host.received == 2 && host.received_slot == b && host.received_generation == bg);
    assert(access(CENTRAL, OUR_VALUE, &ctx, NULL));
    assert(access(PERIPHERAL, OUR_VALUE+1, &ctx, NULL));
    ctx.offset = 1;
    assert(access(PERIPHERAL, OUR_VALUE, &ctx, NULL) == BLE_ATT_ERR_INVALID_OFFSET);
    ctx.offset = 0;
    host.reject = true;
    assert(access(PERIPHERAL, OUR_VALUE, &ctx, NULL) == BLE_ATT_ERR_INSUFFICIENT_RES);
    host.reject = false;
    m.len = 513;
    assert(access(PERIPHERAL, OUR_VALUE, &ctx, NULL));
    m.len = 0;
    assert(access(PERIPHERAL, OUR_VALUE, &ctx, NULL));
    assert(host.received == 2 && host.rejected == 1);
    mtu(PERIPHERAL, 185);
    step(50);
    assert(view.link[b].budget == 182);
    mutable_copy(b, 182);
    disconnect_peer(PERIPHERAL);
    step(2500);
    assert(!view.link[b].generation && host.notified == 1);
    connect_peer(PERIPHERAL, 247);
    subscribe(PERIPHERAL, true);
    step(100);
    assert(get_slot(false, 244) == b && view.link[b].generation != bg);
    assert(bc_radio_send(&radio, b, bg, host.expected, 100) == BC_TX_DROP);
    assert(view.drops >= 3);
    mutable_copy(a, 120);
    stop();
    assert(host.written == 1 && !host.scanning && !host.advertising);
    ++groups;
}

static void tagged(unsigned slot, unsigned flags)
{
    host.expected_n = 80;
    memset(host.expected, 0x55, host.expected_n);
    assert(bc_radio_post(&radio, slot, view.link[slot].generation,
                         host.expected, host.expected_n, flags) == BC_TX_OK);
    step(10);
}

static void test_ordering(void)
{
    bc_diag_reset();
    start(SGBC_POWER_BALANCED);
    advert(true);
    connect_peer(CENTRAL, 517);
    discover(false);
    step(100);
    unsigned a = get_slot(true, 512);
    connect_peer(PERIPHERAL, 247);
    step(100);
    assert(!bc_metrics[D_ready_peripheral]);
    subscribe(PERIPHERAL,true);
    step(100);
    unsigned b = get_slot(false,244);
    assert(bc_metrics[D_ready_central] == 1 && bc_metrics[D_ready_peripheral] == 1);
    assert(bc_metrics[D_mtu_central] == 517 && bc_metrics[D_mtu_peripheral] == 247);
    unsigned ann = BC_TAG_ANN|BC_FIRST|BC_LAST;
    unsigned pub = BC_TAG_PUB|BC_FIRST|BC_LAST;
    tagged(a,pub);
    assert(!host.written && bc_metrics[D_drop_tx_no_ann] == 1);
    failure = WRITE_BUSY;
    tagged(a,ann);
    assert(!bc_metrics[D_tx_ann_complete] && bc_metrics[D_tx_retry]);
    step(1001);
    failure = NONE;
    assert(bc_metrics[D_drop_tx_deadline] == 1);
    tagged(a,ann);
    tagged(a,pub);
    tagged(b,pub);
    assert(host.written == 2 && !host.notified && bc_metrics[D_drop_tx_no_ann] == 2);
    tagged(b,BC_TAG_ANN|BC_FIRST|BC_SPLIT);
    assert(bc_metrics[D_tx_ann_complete] == 1);
    tagged(b,BC_TAG_ANN|BC_LAST|BC_SPLIT);
    tagged(b,pub);
    assert(bc_metrics[D_tx_ann_complete] == 2 && bc_metrics[D_tx_pub_complete] == 2);
    assert(bc_metrics[D_notify_submit] == 3 && bc_metrics[D_write_submit] == 2);
    assert(bc_metrics[D_tx_accepted] == 8 && bc_metrics[D_tx_dequeued] == 8);
    assert(bc_metrics[D_tx_fragment_submit] == 2);
    assert(!bc_metrics[D_notify_event_ok]);
    struct ble_gap_event ev = {.type=BLE_GAP_EVENT_NOTIFY_TX,
        .notify_tx={.conn_handle=PERIPHERAL,.attr_handle=OUR_VALUE}};
    host.adv_cb(&ev,host.adv_arg);
    ev.notify_tx.status = 1;
    host.adv_cb(&ev,host.adv_arg);
    assert(bc_metrics[D_notify_event_ok] == 1 && bc_metrics[D_notify_event_fail] == 1);
    disconnect_peer(PERIPHERAL);
    step(500);
    connect_peer(PERIPHERAL,247);
    subscribe(PERIPHERAL,true);
    step(100);
    tagged(get_slot(false,244),pub);
    assert(bc_metrics[D_drop_tx_no_ann] == 3 && host.notified == 3);
    tagged(a,pub);
    assert(host.written==3);
    tagged(get_slot(false,244),ann);
    tagged(get_slot(false,244),pub);
    assert(host.notified==5);
    disconnect_peer(CENTRAL);
    step(100);
    tagged(get_slot(false,244),pub);
    assert(host.notified==6 && bc_metrics[D_tx_pub_complete]==5);
    stop();
    ++groups;
}

static void test_lifecycle(void)
{
    bc_radio_t other = {0};
    for (unsigned i = 0; i < 100; ++i) {
        start((sgbc_power_t)(i % 3));
        assert(!bc_radio_start(&other, SGBC_POWER_LOW, offer, &host));
        assert(!bc_radio_poll(&other, &view));
        assert(!bc_radio_stop(&other));
        stop();
        assert(!bc_radio_poll(&radio, &view));
    }
    for (failure = INIT; failure <= ENABLE; ++failure) {
        assert(!bc_radio_start(&radio, SGBC_POWER_LOW, offer, &host));
        stop();
    }
    for (failure = ADDRESS; failure <= DISCOVER; ++failure) {
        prepare(SGBC_POWER_LOW);
        ble_hs_cfg.sync_cb();
        assert(!bc_radio_poll(&radio, &view));
        stop();
    }
    failure = NONE;
    for (enum failure f = STOP; f <= DEINIT; ++f) {
        start(SGBC_POWER_FAST);
        failure = f;
        assert(!bc_radio_stop(&radio));
        assert(!bc_radio_poll(&radio, &view));
        assert(!bc_radio_start(&other, SGBC_POWER_LOW, offer, &host));
        failure = NONE;
        stop();
    }
    prepare(SGBC_POWER_FAST);
    stop();
    start(SGBC_POWER_FAST);
    delayed_pump = true;
    assert(!bc_radio_stop(&radio) && host.enabled);
    assert(!bc_radio_poll(&radio, &view));
    delayed_pump = false;
    stop();
    start(SGBC_POWER_LOW);
    ble_hs_cfg.reset_cb(1);
    assert(!bc_radio_poll(&radio, &view));
    stop();
    ++groups;
}

static void test_retry(void)
{
    start(SGBC_POWER_LOW);
    connect_peer(PERIPHERAL, 185);
    subscribe(PERIPHERAL, true);
    step(50);
    unsigned b = get_slot(false, 182);
    for (enum failure f = MB_MISSING; f <= MB_BUSY; ++f) {
        unsigned n = host.notified;
        failure = f;
        mutable_copy(b, 80);
        step(50);
        assert(host.notified == n && !host.alloc);
        failure = NONE;
        step(50);
        assert(host.notified == n+1 && !host.alloc);
    }
    unsigned n = host.notified;
    unsigned depth = 0;
    for (; depth < 16; ++depth) {
        bc_tx_result_t ret = bc_radio_send(&radio, b, view.link[b].generation,
                                           host.expected, host.expected_n);
        if (ret == BC_TX_BUSY) break;
        assert(ret == BC_TX_OK);
    }
    assert(depth && depth < 16);
    step(1100);
    assert(host.notified == n && view.drops == depth);
    for (unsigned i = 0; i < 73; ++i) {
        mutable_copy(b, 64+i);
        step(5);
    }
    assert(host.notified == n+73);
    subscribe(PERIPHERAL, false);
    step(50);
    assert(!view.link[b].generation && host.disconnected);
    stop();
    ++groups;
}

static void test_discovery(void)
{
    start(SGBC_POWER_LOW);
    advert(true);
    connect_peer(CENTRAL, 247);
    ble_gatt_mtu_fn *stale = gatt.mtu;
    void *cookie = gatt.arg;
    disconnect_peer(CENTRAL);
    step(500);
    advert(true);
    assert(!host.linking && host.scanning);
    step(1500);
    advert(true);
    connect_peer(CENTRAL, 247);
    stale(CENTRAL, &success, 247, cookie);
    assert(!gatt.svc);
    discover(true);
    assert(host.disconnected == 1 && !host.subscriptions);
    disconnect_peer(CENTRAL);
    step(3999);
    advert(true);
    assert(!host.linking && host.scanning);
    step(1);
    advert(true);
    connect_peer(CENTRAL, 23);
    gatt.mtu(CENTRAL, &success, 23, gatt.arg);
    assert(host.disconnected == 2);
    disconnect_peer(CENTRAL);
    step(500);
    connect_peer(PERIPHERAL, 23);
    step(16000);
    assert(host.disconnected == 3);
    stop();
    start(SGBC_POWER_FAST);
    advert(true);
    assert(host.linking);
    stop();
    assert(!host.linking);
    ++groups;
}

static void test_client_completion(void)
{
    bc_diag_reset();
    start(SGBC_POWER_BALANCED);
    advert(true);
    connect_peer(CENTRAL,247);
    failure=DEFER_CCCD;
    discover(false);
    failure=NONE;
    subscribe(CENTRAL,true); /* unrelated local server event */
    step(250);
    assert(!bc_metrics[D_ready_central] && !bc_metrics[D_ready_peripheral]);
    assert(!bc_metrics[D_subscribed_central] && !host.disconnected);
    struct ble_gatt_attr a={.handle=CCCD};
    gatt.attr(CENTRAL,&success,&a,gatt.arg);
    step(50);
    unsigned slot=get_slot(true,244);
    uint32_t generation=view.link[slot].generation;
    subscribe(CENTRAL,false);
    struct ble_gap_event duplicate={.type=BLE_GAP_EVENT_CONNECT,.connect={.conn_handle=CENTRAL}};
    host.connect_cb(&duplicate,host.connect_arg);
    step(10);
    assert(!host.disconnected && view.link[slot].generation==generation);
    assert(bc_metrics[D_gatt_cccd_ok]==1 && bc_metrics[D_gatt_dup_event]==1);
    struct ble_gap_event end={.type=BLE_GAP_EVENT_DISCONNECT,
        .disconnect={.conn=host.desc[CENTRAL],.reason=0x213}};
    host.connect_cb(&end,host.connect_arg);
    bc_link_result row=bc_link_read(0);
    assert(row.seq==1 && row.role==1 && row.reason==0x213 && row.ms==310 &&
           row.stage==8 && row.cause==0);
    stop();

    bc_diag_reset();
    start(SGBC_POWER_BALANCED);
    advert(true);
    connect_peer(CENTRAL,247);
    failure=DEFER_CCCD;
    discover(false);
    failure=NONE;
    struct ble_gatt_error error={.status=0x105};
    gatt.attr(CENTRAL,&error,NULL,gatt.arg);
    assert(host.disconnected==1);
    disconnect_peer(CENTRAL);
    row=bc_link_read(0);
    assert(row.phase==5 && row.stage==5 && row.status==0x105 && row.cause==2);
    assert(!bc_metrics[D_gatt_cccd_ok]);
    stop();

    bc_diag_reset();
    start(SGBC_POWER_BALANCED);
    advert(true);
    connect_peer(CENTRAL,247);
    struct ble_gatt_error timeout={.status=BLE_HS_ETIMEOUT};
    gatt.mtu(CENTRAL,&timeout,0,gatt.arg);
    /* The NimBLE timeout path, not this callback, requests termination. */
    assert(!host.disconnected && !bc_metrics[D_gatt_term_request]);
    disconnect_peer(CENTRAL);
    assert(bc_link_read(0).status==BLE_HS_ETIMEOUT);
    stop();
    ++groups;
}

static void test_server_order(void)
{
    bc_diag_reset();
    start(SGBC_POWER_BALANCED);
    connect_peer(PERIPHERAL,23);
    subscribe(PERIPHERAL,true);
    step(20);
    assert(!bc_metrics[D_ready_peripheral] && !bc_metrics[D_ready_central]);
    struct os_mbuf m={.len=16};
    struct ble_gatt_access_ctxt ctx={.op=BLE_GATT_ACCESS_OP_WRITE_CHR,.om=&m};
    assert(host.chr->access_cb(PERIPHERAL,OUR_VALUE,&ctx,NULL));
    mtu(PERIPHERAL,247);
    step(10);
    (void)get_slot(false,244);
    assert(bc_metrics[D_ready_peripheral]==1 && bc_metrics[D_gatt_local_notify]==1);
    assert(!bc_metrics[D_gatt_cccd_ok] && !host.subscriptions);
    subscribe(PERIPHERAL,false);
    disconnect_peer(PERIPHERAL);
    bc_link_result row=bc_link_read(0);
    assert(row.role==2 && row.cause==6 && row.stage==8 && row.ms==30);
    stop();
    ++groups;
}

static void test_setup_pressure(void)
{
    bc_diag_reset();
    start(SGBC_POWER_BALANCED);
    advert(true);
    failure=MTU_ALREADY;
    connect_peer(CENTRAL,23);
    failure=NONE;
    assert(!host.disconnected && !gatt.svc);
    mtu(CENTRAL,247);
    assert(gatt.svc && !host.disconnected);
    gatt.svc(CENTRAL,&done,NULL,gatt.arg);
    assert(!host.disconnected);
    step(300);
    gatt.svc(CENTRAL,&done,NULL,gatt.arg);
    assert(host.disconnected==1);
    disconnect_peer(CENTRAL);
    assert(bc_link_read(0).stage==2 && bc_link_read(0).phase==2);
    stop();
    start(SGBC_POWER_BALANCED);
    advert(true);
    failure=MTU_BUSY;
    connect_peer(CENTRAL,517);
    failure=NONE;
    step(199);
    assert(!gatt.mtu);
    step(1);
    failure=CCCD_BUSY;
    discover(false);
    failure=NONE;
    assert(!host.disconnected && !host.subscriptions);
    step(200);
    assert(host.subscriptions==1 && bc_metrics[D_gatt_proc_retry]==2);
    struct ble_gatt_attr bad={.handle=CCCD+1};
    gatt.attr(CENTRAL,&success,&bad,gatt.arg);
    assert(host.disconnected==1);
    step(5000);
    assert(host.disconnected==2 && bc_metrics[D_gatt_term_retry]==1);
    disconnect_peer(CENTRAL);
    assert(bc_link_read(1).cause==3);
    stop();
    ++groups;
}

static void test_collision(void)
{
    /* A pending outbound connection and an inbound link to the same address.
     * Retain the first link even when completion events arrive in reverse order. */
    for (unsigned first=0; first<2; ++first) {
        bc_diag_reset();
        start(SGBC_POWER_BALANCED);
        advert(true);
        assert(host.linking);
        if (!first) connect_peer(CENTRAL,247);
        host.desc[PERIPHERAL].role=BLE_GAP_ROLE_SLAVE;
        host.desc[PERIPHERAL].conn_handle=PERIPHERAL;
        host.desc[PERIPHERAL].peer_ota_addr.val[0]=1;
        host.mtu[PERIPHERAL]=247;
        struct ble_gap_event ev={.type=BLE_GAP_EVENT_CONNECT,.connect={.conn_handle=PERIPHERAL}};
        host.adv_cb(&ev,host.adv_arg);
        if (first) connect_peer(CENTRAL,247);
        assert(host.disconnected==1 && bc_metrics[D_gatt_collision]==1);
        disconnect_peer(first ? CENTRAL : PERIPHERAL);
        if (first) subscribe(PERIPHERAL,true);
        else discover(false);
        step(1000);
        (void)get_slot(!first,244);
        assert(bc_metrics[D_ready_central]+bc_metrics[D_ready_peripheral]==1);
        assert(bc_metrics[D_gatt_collision_down]==1 && !bc_metrics[D_link_down]);
        assert(bc_link_read(0).cause==7);
        stop();
        assert(bc_link_read(1).cause==8 && bc_link_read(1).reason==65535);
    }
    ++groups;
}

static void test_reconnect_bound(void)
{
    bc_diag_reset();
    start(SGBC_POWER_BALANCED);
    for (unsigned k=0;k<60;++k) {
        if (host.scanning) advert(true);
        if (host.linking) {
            connect_peer(CENTRAL,23);
            gatt.mtu(CENTRAL,&success,23,gatt.arg);
            disconnect_peer(CENTRAL);
        }
        step(1000);
    }
    assert(host.connected==5 && host.disconnected==5 && host.advertising);
    assert(bc_metrics[D_gatt_backoff_skip] && bc_metrics[D_gatt_backoff_ms]==30000);
    assert(bc_link_read(4).cause==4 && bc_link_read(4).status==23);
    /* Inbound subscriptions remain possible while the outgoing role cools. */
    connect_peer(PERIPHERAL,247);
    subscribe(PERIPHERAL,true);
    step(100);
    (void)get_slot(false,244);
    stop();
    assert(bc_link_read(5).seq==6 && bc_link_read(5).role==2 && bc_link_read(5).cause==8);
    for (unsigned i=0;i<42;++i) bc_link_record((bc_link_result){.ms=i,.role=2});
    assert(bc_link_read(7).seq==48 && bc_link_read(7).ms==41);
    bc_diag_reset();
    assert(!bc_link_read(0).seq && !bc_link_read(40).seq);
    ++groups;
}

static void test_adverts(void)
{
    start(SGBC_POWER_LOW);
    uint8_t bytes[255] = {17, 7};
    memcpy(bytes+2, host.fields.uuids128->value, 16);
    struct ble_gap_event ev = {.type = BLE_GAP_EVENT_DISC,
        .disc = {.data = bytes, .event_type = BLE_HCI_ADV_RPT_EVTYPE_ADV_IND}};
    /* 18 bytes is the only valid length for this UUID structure. All
     * trailing zero-length fields and non-legacy lengths are malformed. */
    for (unsigned n = 0; n <= 255; ++n) {
        if (n == 18) continue;
        ev.disc.length_data = n;
        host.disc_cb(&ev, host.disc_arg);
        assert(host.scanning && !host.linking && !host.connected);
    }
    ev.disc.length_data = 18;
    /* Check every possible value of the first AD structure length. */
    for (unsigned n = 0; n <= 255; ++n) {
        if (n == 17) continue;
        bytes[0] = n;
        host.disc_cb(&ev, host.disc_arg);
        assert(host.scanning && !host.linking && !host.connected);
    }
    bytes[0] = 17;
    ev.disc.event_type++;
    host.disc_cb(&ev, host.disc_arg);
    assert(host.scanning && !host.connected);
    ev.disc.event_type--;
    bytes[1] = 6;
    host.disc_cb(&ev, host.disc_arg);
    assert(host.connected == 1 && host.linking);
    stop();
    ++groups;
}

static void test_mtu_and_throttle(void)
{
    start(SGBC_POWER_BALANCED);
    connect_peer(PERIPHERAL, 247);
    subscribe(PERIPHERAL, true);
    step(1000);
    unsigned b = get_slot(false, 244);
    uint32_t bg = view.link[b].generation;
    for (unsigned n = 0; n <= UINT16_MAX; ++n) {
        uint16_t budget = n < 47 || n > 517 ? 0 : n > 515 ? 512 : n - 3;
        mtu(PERIPHERAL, n);
        step(0);
        assert(view.link[b].budget == budget && view.link[b].generation == bg);
    }
    mtu(PERIPHERAL, 247);
    connect_peer(SPARE, 247);
    subscribe(SPARE, true);
    step(1000);
    host.expected_n = 64;
    struct os_mbuf m = {.len = 64};
    struct ble_gatt_access_ctxt ctx = {.op = BLE_GATT_ACCESS_OP_WRITE_CHR, .om = &m};
    int (*access)(uint16_t, uint16_t, struct ble_gatt_access_ctxt *, void *) = host.chr->access_cb;
    for (unsigned i = 0; i < 100; ++i)
        assert(!access(PERIPHERAL, OUR_VALUE, &ctx, NULL));
    assert(access(PERIPHERAL, OUR_VALUE, &ctx, NULL) == BLE_ATT_ERR_INSUFFICIENT_RES);
    assert(host.received == 100 && !host.rejected);
    assert(!access(SPARE, OUR_VALUE, &ctx, NULL));
    step(999);
    assert(access(PERIPHERAL, OUR_VALUE, &ctx, NULL) == BLE_ATT_ERR_INSUFFICIENT_RES);
    step(1);
    assert(!access(PERIPHERAL, OUR_VALUE, &ctx, NULL));
    assert(host.received == 102 && view.drops == 2);
    stop();
    ++groups;
}

#if CONFIG_IDF_TARGET_ESP32P4
void test_hosted(bc_radio_rx_t rx, void *owner);
#endif
static void test_empty_service(void)
{
    for (unsigned f=0; f<6; ++f) {
        bc_diag_reset();
        start(SGBC_POWER_BALANCED);
        advert(true);
        connect_peer(CENTRAL,247);
        walks=0;
        gatt.mtu(CENTRAL,&success,247,gatt.arg);
        ble_gatt_svc_fn *stale=gatt.svc;
        void *token=gatt.arg;
        struct ble_gatt_svc match={.start_handle=BEGIN,.end_handle=LAST};
        match.uuid.u128=*(const ble_uuid128_t*)host.svc->uuid;
        struct ble_gatt_svc other={.start_handle=1,.end_handle=8,.uuid.u16=BLE_UUID16_INIT(0x1800)};
        struct ble_gatt_error err={.status=0x105};
        stale(CENTRAL,f==4 ? &err : &done,NULL,token);
        if (f==4) {
            assert(host.disconnected && !walks);
        } else if (f==5) {
            step(16000);
            assert(host.disconnected && !walks);
        } else {
            step(299);
            assert(!host.disconnected && !walks);
            step(1);
            assert(walks==1 && gatt.svc!=stale);
            stale(CENTRAL,&success,&match,token);
            stale(CENTRAL,&done,NULL,token);
            assert(!gatt.chr && !host.disconnected);
            gatt.svc(CENTRAL,&success,&other,token);
            if (f==0) {
                discover(false);
                assert(host.subscriptions==1 && !host.disconnected);
            } else {
                if (f==2) {
                    gatt.svc(CENTRAL,&success,&match,token);
                    gatt.svc(CENTRAL,&success,&match,token);
                } else if (f==3) {
                    match.end_handle=match.start_handle;
                    gatt.svc(CENTRAL,&success,&match,token);
                } else gatt.svc(CENTRAL,&done,NULL,token);
                assert(host.disconnected && !host.subscriptions && !gatt.chr);
            }
            assert(walks==1);
        }
        disconnect_peer(CENTRAL);
        stop();
    }
    ++groups;
}
int main(void)
{
    test_empty_service();
    test_lifecycle();
    test_roles();
    test_ordering();
    test_retry();
    test_discovery();
    test_client_completion();
    test_server_order();
    test_setup_pressure();
    test_collision();
    test_reconnect_bound();
    test_adverts();
    test_mtu_and_throttle();
#if CONFIG_IDF_TARGET_ESP32P4
    test_hosted(offer, &host);
    ++groups;
    const char *profile = "hosted";
#else
    const char *profile = "native";
#endif
    assert(!host.initialized && !host.alloc && !queue.next);
    printf("adapter mock=%s groups=%u cycles=100 mtu_cases=65536 bad_ads=510 pass=1\n", profile, groups);
    return 0;
}

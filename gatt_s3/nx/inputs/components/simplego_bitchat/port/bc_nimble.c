// SPDX-License-Identifier: AGPL-3.0-only
/* NimBLE owns connection state and submits every ATT operation on its host
 * task. One service worker posts bounded outbound values and consumes a
 * published link view. See docs/BLE.md for release sources and limits. */
#include "bc_radio.h"
#include "bc_diag.h"
#include "bc_crypto.h"
#include <stdatomic.h>
#include <string.h>
#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "os/os_mbuf.h"

#if CONFIG_BT_NIMBLE_NVS_PERSIST || CONFIG_BT_NIMBLE_GATT_CACHING || \
    CONFIG_BT_HCI_LOG_DEBUG_EN || CONFIG_BLE_LOG_ENABLED || CONFIG_BT_CTRL_LE_LOG_EN || \
    CONFIG_BT_LE_CONTROLLER_LOG_ENABLED || CONFIG_BT_NIMBLE_LOG_LEVEL != 4
#error "Disable NimBLE persistence, caching, logging and packet tracing"
#endif
#if CONFIG_BT_NIMBLE_TRANSPORT_EVT_SIZE < 257 || CONFIG_BT_NIMBLE_MAX_CONNECTIONS < 2
#error "Use the supplied NimBLE configuration"
#endif
#if CONFIG_IDF_TARGET_ESP32P4
#include "bc_hosted.inc"
#elif !CONFIG_BT_CONTROLLER_ENABLED
#error "Native NimBLE needs the local BLE controller"
#endif

#if CONFIG_SGBC_TEST_INBOUND_ONLY
#if !CONFIG_IDF_TARGET_ESP32S3
#error "Inbound test mode requires ESP32-S3"
#endif
#define INBOUND_ONLY 1
#else
#define INBOUND_ONLY 0
#endif

/* Mainnet, little-endian UUIDs as required by the NimBLE host. */
static const ble_uuid128_t service_uuid = BLE_UUID128_INIT(
    0x5c,0x4b,0x3a,0x2c,0x1d,0x8e,0x3f,0x9b,0x5a,0x4c,0x9e,0x4a,0x2d,0x5e,0x7b,0xf4);
static const ble_uuid128_t data_uuid = BLE_UUID128_INIT(
    0x5d,0x4c,0x3b,0x2a,0x1f,0x0e,0x9d,0x8c,0x5b,0x4a,0xf6,0xe5,0xd4,0xc3,0xb2,0xa1);

enum {
    ATT_CAP = 512, MIN_VALUE = 44, TX_DEPTH = 3, TX_CYCLE = TX_DEPTH * 2,
    SLOT_COUNT = INBOUND_ONLY ? 1 : CONFIG_BT_NIMBLE_MAX_CONNECTIONS < BC_RADIO_LINKS ?
                 CONFIG_BT_NIMBLE_MAX_CONNECTIONS : BC_RADIO_LINKS,
    BUDGET_MASK = 1023, CENTRAL_BIT = 1024, GENERATION_SHIFT = 11,
    SETUP_MS = 15000, DISCONNECT_MS = 5000, ACCEPT_MS = 1000, RX_PER_S = 100
};

typedef enum { UNUSED, WAIT_MTU, SERVICE, CHARACTERISTIC, DESCRIPTOR, SUBSCRIBING,
               WAIT_SUBSCRIBE, USABLE, RETIRING } phase_t;
enum { UP=1, MTU_OK, SERVICE_OK, VALUE_OK, DESCRIPTORS_OK, CCCD_OK,
       NOTIFY_ON, READY, ANN_SENT, PUBLIC_SENT, PRIVATE_SENT };
enum { REMOTE=0, SUBMIT_ERROR, CALLBACK_ERROR, INVALID_RESULT, LOW_MTU,
       SETUP_TIMEOUT, UNSUBSCRIBED, DUPLICATE_PATH, OWNER_STOP };
typedef struct {
    uint32_t generation;
    int64_t since, retry_at;
    uint8_t stage, cause, failed_phase, retries;
    uint16_t status;
    bool mtu_already, notify_on, all_services;
    uint16_t conn, value, first, last, cccd;
    bool central, announced, train_ok;
    phase_t phase;
    ble_addr_t peer;
    int64_t deadline, rx_start;
    unsigned rx_count;
} path_t;

typedef struct {
    uint32_t slot, generation;
    int64_t expiry;
    uint16_t len;
    uint8_t tag, tried;
    uint8_t bytes[ATT_CAP];
} tx_t;

/* A single bounded SPSC queue. Publish the entire slot descriptor with a
 * single atomic store so that reuse cannot mix a budget with another epoch.
 * Use atomic loads/stores only on external memory. */
typedef struct __attribute__((__may_alias__)) {
    bc_radio_rx_t rx;
    void *owner;
    sgbc_power_t power;
    struct ble_npl_event pump;
    struct ble_gatt_chr_def chrs[2];
    struct ble_gatt_svc_def svcs[2];
    uint16_t local;
    uint8_t own_type;
    path_t links[BC_RADIO_LINKS];
    atomic_uint published[BC_RADIO_LINKS];
    uint32_t serial;
    /* Volatile scheduling state. Never exported. */
    struct { ble_addr_t peer; int64_t until; unsigned strikes; } cooldown[SLOT_COUNT];
    ble_addr_t dialing;
    bool outbound;
    struct { uint16_t h; uint8_t role; int64_t since; } denied[SLOT_COUNT];
    int64_t scan_at, adv_at;
    uint8_t failures;
    bool synced;
    atomic_bool ready, failed, closing, quiescent, exited;
    atomic_uint drops, head, tail;
    tx_t tx[TX_DEPTH];
    bool port_up, controller, task_up, stop_sent, event_up;
} radio_t;

_Static_assert(sizeof(radio_t) <= BC_RADIO_BYTES, "Increase brokered radio context");
_Static_assert(_Alignof(radio_t) <= _Alignof(bc_radio_t), "Radio context alignment");
_Static_assert(sizeof(unsigned) == sizeof(uint32_t), "Need 32-bit slot publication");
static _Atomic(radio_t *) active;

static int gap(struct ble_gap_event *, void *);
static int64_t clock_ms(void) { return esp_timer_get_time() / 1000; }
static radio_t *opened(void)
{
    radio_t *r = atomic_load(&active);
    return r && !atomic_load(&r->closing) && !atomic_load(&r->failed) ? r : NULL;
}

static void rejected(radio_t *r, bc_diag_index cause)
{
    hit(cause);
    /* Only the NimBLE task writes the count. */
    uint32_t n = atomic_load(&r->drops);
    if (n != UINT32_MAX) atomic_store(&r->drops, n + 1u);
}

static path_t *lookup(radio_t *r, uint16_t handle)
{
    if (r) for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        path_t *p = &r->links[i];
        if (p->phase != UNUSED && p->conn == handle) return p;
    }
    return NULL;
}

static unsigned available(const path_t *p)
{
    if (p->phase != USABLE) return 0;
    unsigned mtu = ble_att_mtu(p->conn);
    gauge(p->central ? D_mtu_central : D_mtu_peripheral, mtu);
    if (mtu < MIN_VALUE + 3u || mtu > 517) return 0;
    return mtu - 3u < ATT_CAP ? mtu - 3u : ATT_CAP;
}

static void publish(radio_t *r, path_t *p)
{
    unsigned v = 0;
    if (p->phase != UNUSED && p->phase != RETIRING) {
        v = (p->generation << GENERATION_SHIFT) | (p->central ? CENTRAL_BIT : 0u) |
            available(p);
    }
    atomic_store(&r->published[p - r->links], v);
}

static bool same_address(const ble_addr_t *a, const ble_addr_t *b)
{
    return a->type==b->type && !sodium_memcmp(a->val,b->val,sizeof a->val);
}

#if !INBOUND_ONLY
static bool cooling(radio_t *r, const ble_addr_t *addr)
{
    for (unsigned i=0; i<SLOT_COUNT; ++i) {
        if (r->cooldown[i].until>clock_ms() && same_address(addr,&r->cooldown[i].peer)) {
            hit(D_gatt_backoff_skip);
            return true;
        }
    }
    return false;
}

#endif
static void cooldown(radio_t *r, const ble_addr_t *addr, bool success)
{
    unsigned slot=0;
    for (unsigned i=0; i<SLOT_COUNT; ++i) {
        if (r->cooldown[i].strikes && same_address(addr,&r->cooldown[i].peer)) {
            if (success) sodium_memzero(&r->cooldown[i],sizeof r->cooldown[i]);
            slot=i;
            break;
        }
        if (r->cooldown[i].until<r->cooldown[slot].until) slot=i;
    }
    if (success) return;
    unsigned n=r->cooldown[slot].strikes;
    if (!same_address(addr,&r->cooldown[slot].peer) ||
        clock_ms()>r->cooldown[slot].until+60000) n=0;
    unsigned wait=n<4 ? (2000u<<n) : 30000u;
    r->cooldown[slot].peer=*addr;
    r->cooldown[slot].strikes=n<4 ? n+1 : 4;
    r->cooldown[slot].until=clock_ms()+wait;
    gauge(D_gatt_backoff_ms,wait);
}

static void terminate_link(uint16_t h)
{
    hit(D_gatt_term_request);
    int rc=ble_gap_terminate(h,BLE_ERR_REM_USER_CONN_TERM);
    if (rc) { hit(D_gatt_term_error); gauge(D_gatt_term_rc,(unsigned)rc); }
}

static void retire(radio_t *r, path_t *p, unsigned cause, unsigned status)
{
    if (p->phase==RETIRING || p->phase==UNUSED) return;
    rejected(r,D_drop_link_retire);
    p->failed_phase=p->phase;
    p->cause=cause;
    p->status=(uint16_t)status;
    p->phase=RETIRING;
    p->deadline=clock_ms()+DISCONNECT_MS;
    publish(r,p);
    /* IDF 6.1.1 ble_gattc_timer terminates immediately after the timeout
     * callback. A link-loss callback can precede GAP DISCONNECT as well. */
    if (cause!=CALLBACK_ERROR || (status!=BLE_HS_ETIMEOUT && status!=BLE_HS_ENOTCONN))
        terminate_link(p->conn);
}

static void record_down(radio_t *r, path_t *p, unsigned reason)
{
    int64_t duration=clock_ms()-p->since;
    if (p->central && (p->stage<READY || duration<5000))
        cooldown(r,&p->peer,false);
    bc_link_record((bc_link_result){.role=p->central ? 1u : 2u, .stage=p->stage,
        .phase=p->failed_phase ? p->failed_phase : p->phase, .cause=p->cause,
        .status=p->status, .reason=reason,
        .ms=duration>UINT32_MAX ? UINT32_MAX : (unsigned)duration});
    sodium_memzero(p,sizeof *p);
    publish(r,p);
}

static void check_ready(radio_t *r, path_t *p)
{
    if (p->phase==RETIRING || p->phase==UNUSED) return;
    if (p->central) {
        if (p->phase!=USABLE && p->stage!=CCCD_OK) return;
    } else if (!p->notify_on) return;
    unsigned mtu=ble_att_mtu(p->conn);
    if (mtu>=MIN_VALUE+3u && mtu<=517 && p->phase!=USABLE) {
        p->phase=USABLE;
        p->stage=READY;
        if (!p->central) cooldown(r,&p->peer,true);
    }
    publish(r,p);
}

#if !INBOUND_ONLY
static void request(radio_t *, path_t *);
static void advance(radio_t *r, path_t *p, unsigned last, phase_t next)
{
    p->stage=last;
    p->phase=next;
    p->retry_at=0;
    request(r,p);
}

static void bad_result(radio_t *r, path_t *p, const struct ble_gatt_error *e)
{
    unsigned code=e ? e->status : 0;
    retire(r,p,code && code!=BLE_HS_EDONE ? CALLBACK_ERROR : INVALID_RESULT,code);
}

/* Discovery procedure callbacks carry a generation cookie, never a pointer
 * to a slot which could already have been reassigned on a disconnect. */
static path_t *procedure(radio_t *r, uint16_t h, void *token, phase_t phase)
{
    path_t *p = lookup(r, h);
    return p && p->central && p->phase == phase &&
           p->generation == (uintptr_t)token ? p : NULL;
}

static int enabled(uint16_t h, const struct ble_gatt_error *e,
                   struct ble_gatt_attr *a, void *token)
{
    radio_t *r = opened();
    path_t *p = procedure(r, h, token, SUBSCRIBING);
    if (p) {
        if (!e || e->status || !a || a->handle != p->cccd) bad_result(r,p,e);
        else {
            hit(D_gatt_cccd_ok);
            hit(D_subscribed_central);
            p->stage=CCCD_OK;
            check_ready(r,p);
        }
    }
    return 0;
}

static int descriptor(uint16_t h, const struct ble_gatt_error *e, uint16_t val,
                      const struct ble_gatt_dsc *d, void *token)
{
    radio_t *r = opened();
    path_t *p = procedure(r, h, token, DESCRIPTOR);
    if (!p) return 0;
    if (e && e->status == 0 && d && val == p->value &&
        d->handle > val && d->handle <= p->last) {
        if (ble_uuid_u16(&d->uuid.u) == 0x2902) {
            if (p->cccd) bad_result(r,p,e);
            else p->cccd = d->handle;
        }
    } else if (e && e->status == BLE_HS_EDONE && p->cccd) {
        hit(D_gatt_dsc_ok);
        advance(r,p,DESCRIPTORS_OK,SUBSCRIBING);
    } else bad_result(r,p,e);
    return 0;
}

static int characteristic(uint16_t h, const struct ble_gatt_error *e,
                          const struct ble_gatt_chr *c, void *token)
{
    radio_t *r = opened();
    path_t *p = procedure(r, h, token, CHARACTERISTIC);
    if (!p) return 0;
    const unsigned props = BLE_GATT_CHR_PROP_NOTIFY | BLE_GATT_CHR_PROP_WRITE_NO_RSP;
    if (e && !e->status && c) {
        if (c->def_handle <= p->first || c->val_handle <= c->def_handle) {
            bad_result(r,p,e);
        } else if (!ble_uuid_cmp(&c->uuid.u, &data_uuid.u)) {
            if (p->value || c->val_handle >= p->last || (c->properties & props) != props)
                bad_result(r,p,e);
            else p->value = c->val_handle;
        } else if (p->value && c->def_handle <= p->last) {
            /* Stop before the next definition. Never subscribe to its CCCD. */
            if (c->def_handle <= p->value) bad_result(r,p,e);
            else p->last = c->def_handle - 1u;
        }
    } else if (e && e->status == BLE_HS_EDONE && p->value && p->value < p->last) {
        hit(D_gatt_chr_ok);
        advance(r,p,VALUE_OK,DESCRIPTOR);
    } else bad_result(r,p,e);
    return 0;
}

static int service_result(bool all, uint16_t h, const struct ble_gatt_error *e,
                   const struct ble_gatt_svc *s, void *token)
{
    radio_t *r = opened();
    path_t *p = procedure(r, h, token, SERVICE);
    if (!p || all!=p->all_services) return 0;
    /* A filtered search may finish without yielding our service. Try a single
     * full primary service walk on this same connection and original deadline.
     * Each procedure has its own callback to reject late filtered results. */
    if (!all && e && e->status==BLE_HS_EDONE && !s && !p->first) {
        p->all_services=true;
        p->retry_at=clock_ms()+300;
        p->status=BLE_HS_EDONE;
        return 0;
    }
    if (all && e && !e->status && s && s->start_handle &&
        s->start_handle<=s->end_handle && ble_uuid_cmp(&s->uuid.u,&service_uuid.u)) return 0;
    if (e && !e->status && s && !p->first && s->start_handle &&
        s->start_handle < s->end_handle && !ble_uuid_cmp(&s->uuid.u, &service_uuid.u)) {
        p->first = s->start_handle;
        p->last = s->end_handle;
    } else if (e && e->status == BLE_HS_EDONE && p->first) {
        hit(D_gatt_svc_ok);
        advance(r,p,SERVICE_OK,CHARACTERISTIC);
    } else bad_result(r,p,e);
    return 0;
}

static int service(uint16_t h, const struct ble_gatt_error *e,
                   const struct ble_gatt_svc *s, void *token)
{
    return service_result(false,h,e,s,token);
}

static int all_services(uint16_t h, const struct ble_gatt_error *e,
                        const struct ble_gatt_svc *s, void *token)
{
    return service_result(true,h,e,s,token);
}

static int exchanged(uint16_t h, const struct ble_gatt_error *e, uint16_t mtu, void *token)
{
    radio_t *r = opened();
    path_t *p = procedure(r, h, token, WAIT_MTU);
    if (!p) return 0;
    gauge(D_gatt_mtu_last,mtu);
    if (!e || e->status) bad_result(r,p,e);
    else if (mtu<MIN_VALUE+3u || mtu>517) retire(r,p,LOW_MTU,mtu);
    else {
        hit(D_gatt_mtu_ok);
        advance(r,p,MTU_OK,SERVICE);
    }
    return 0;
}

/* EALREADY can mean that the MTU transaction is still in flight. Never
 * infer a usable path from a request, or from a server subscription. */
static void existing_mtu(radio_t *r, path_t *p)
{
    unsigned mtu=ble_att_mtu(p->conn);
    gauge(D_gatt_mtu_last,mtu);
    if (mtu>=MIN_VALUE+3u && mtu<=517) {
        hit(D_gatt_mtu_ok);
        advance(r,p,MTU_OK,SERVICE);
    }
}

static void request(radio_t *r, path_t *p)
{
    void *token=(void *)(uintptr_t)p->generation;
    uint16_t h=p->conn;
    const uint8_t on[]={1,0};
    int rc;
    phase_t phase=p->phase;
    p->retry_at=0;
    p->status=0;
    switch (phase) {
    case WAIT_MTU: rc=ble_gattc_exchange_mtu(h,exchanged,token); break;
    case SERVICE:
        rc=p->all_services ? ble_gattc_disc_all_svcs(h,all_services,token)
                           : ble_gattc_disc_svc_by_uuid(h,&service_uuid.u,service,token);
        break;
    case CHARACTERISTIC: rc=ble_gattc_disc_all_chrs(h,p->first,p->last,characteristic,token); break;
    case DESCRIPTOR: rc=ble_gattc_disc_all_dscs(h,p->value,p->last,descriptor,token); break;
    case SUBSCRIBING: rc=ble_gattc_write_flat(h,p->cccd,on,sizeof on,enabled,token); break;
    default: return;
    }
    if (!rc || phase!=p->phase) return;
    if (phase==WAIT_MTU && rc==BLE_HS_EALREADY) {
        p->mtu_already=true;
        existing_mtu(r,p);
    } else if (rc==BLE_HS_EBUSY || rc==BLE_HS_EAGAIN || rc==BLE_HS_ENOMEM) {
        hit(D_gatt_proc_retry);
        p->retry_at=clock_ms()+200;
        p->status=(uint16_t)rc;
    } else retire(r,p,SUBMIT_ERROR,rc);
}

#endif
/* Largest complete GATT value on either role. No retained mbuf or pointer.
 * Decoder, admission, user notifications and cryptography run elsewhere. */
static int receive(radio_t *r, path_t *p, struct os_mbuf *om)
{
    if (!p || p->phase != USABLE || !om || !OS_MBUF_PKTLEN(om) ||
        OS_MBUF_PKTLEN(om) > available(p)) {
        rejected(r, !p || p->phase != USABLE ? D_drop_rx_not_ready : D_drop_rx_length);
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    int64_t now = clock_ms();
    if (now - p->rx_start >= 1000) {
        p->rx_start = now;
        p->rx_count = 0;
    }
    if (p->rx_count >= RX_PER_S) {
        rejected(r, D_drop_rx_rate);
        return BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    ++p->rx_count;
    uint8_t raw[ATT_CAP];
    uint16_t n = 0;
    if (ble_hs_mbuf_to_flat(om, raw, sizeof raw, &n) || n != OS_MBUF_PKTLEN(om)) {
        rejected(r, D_drop_rx_copy);
        sodium_memzero(raw, sizeof raw);
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    bool ok = r->rx(r->owner, (unsigned)(p - r->links), p->generation, raw, n);
    sodium_memzero(raw, sizeof raw);
    return ok ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

static int access_value(uint16_t h, uint16_t attr, struct ble_gatt_access_ctxt *ctx, void *arg)
{
    (void)arg;
    radio_t *r = opened();
    if (!r || !ctx || attr != r->local) return BLE_ATT_ERR_UNLIKELY;
    if (ctx->offset) { rejected(r, D_drop_rx_offset); return BLE_ATT_ERR_INVALID_OFFSET; }
    if (ctx->op == BLE_GATT_ACCESS_OP_READ_CHR) return 0;
    path_t *p = lookup(r, h);
    if (ctx->op != BLE_GATT_ACCESS_OP_WRITE_CHR || !p || p->central) {
        rejected(r, D_drop_rx_role);
        return BLE_ATT_ERR_WRITE_NOT_PERMITTED;
    }
    hit(D_rx_write);
    return receive(r, p, ctx->om);
}

static unsigned count_links(radio_t *r)
{
    unsigned n = 0;
    for (unsigned i = 0; i < SLOT_COUNT; ++i) n += r->links[i].phase != UNUSED;
    return n;
}

static bool known_address(radio_t *r, const ble_addr_t *addr)
{
    for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        const path_t *p = &r->links[i];
        if (p->phase != UNUSED && same_address(&p->peer,addr)) return true;
    }
    return false;
}

#if !INBOUND_ONLY
/* Validate all legacy advertising fields, including those after a match. */
static bool advertises_service(const uint8_t *data, size_t n)
{
    if (!data || n > 31) return false;
    bool found = false;
    while (n) {
        size_t field = *data++;
        --n;
        if (!field || field > n) return false;
        if (*data == 6 || *data == 7) {
            if ((field - 1u) % 16u) return false;
            for (size_t i = 1; i < field; i += 16) {
                if (!sodium_memcmp(data + i, service_uuid.value, 16)) found = true;
            }
        }
        data += field;
        n -= field;
    }
    return found;
}

#endif
static void connected(radio_t *r, uint16_t h)
{
    struct ble_gap_conn_desc desc;
    /* A repeated event for an owned handle must never terminate that link. */
    if (lookup(r,h)) { hit(D_gatt_dup_event); return; }
    for (unsigned i=0; i<SLOT_COUNT; ++i)
        if (r->denied[i].role && r->denied[i].h==h) { hit(D_gatt_dup_event); return; }
    if (ble_gap_conn_find(h,&desc)) {
        rejected(r,D_drop_link_collision);
        return;
    }
    bool central=desc.role==BLE_GAP_ROLE_MASTER;
    if (central) r->outbound=false;
    if ((INBOUND_ONLY && desc.role!=BLE_GAP_ROLE_SLAVE) ||
        known_address(r,&desc.peer_ota_addr) || count_links(r)>=SLOT_COUNT) {
        hit(D_gatt_collision);
        rejected(r,D_drop_link_collision);
        for (unsigned i=0; i<SLOT_COUNT; ++i) if (!r->denied[i].role) {
            r->denied[i].h=h;
            r->denied[i].role=central ? 1 : 2;
            r->denied[i].since=clock_ms();
            break;
        }
        terminate_link(h);
        return;
    }
    if (r->serial == UINT32_MAX >> GENERATION_SHIFT) {
        atomic_store(&r->failed, true);
        return;
    }
    for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        path_t *p = &r->links[i];
        if (p->phase != UNUSED) continue;
        hit(central ? D_link_up_central : D_link_up_peripheral);
        *p = (path_t){
            .generation = ++r->serial, .conn = h, .central = central, .since=clock_ms(), .stage=UP,
            .phase = central ? WAIT_MTU : WAIT_SUBSCRIBE,
            .peer = desc.peer_ota_addr, .deadline = clock_ms() + SETUP_MS
        };
        publish(r, p);
#if !INBOUND_ONLY
        if (central) request(r,p);
#endif
        return;
    }
}

static int gap(struct ble_gap_event *ev, void *arg)
{
    (void)arg;
    if (!ev) return 0;
    /* Shutdown rejects traffic, but retain real disconnect outcomes while
     * the host still owns its slots. No callbacks run after host exit. */
    radio_t *r = ev->type==BLE_GAP_EVENT_DISCONNECT ? atomic_load(&active) : opened();
    if (!r) return 0;
    path_t *p;
    switch (ev->type) {
#if !INBOUND_ONLY
    case BLE_GAP_EVENT_DISC:
        if (ev->disc.event_type == BLE_HCI_ADV_RPT_EVTYPE_ADV_IND &&
            advertises_service(ev->disc.data, ev->disc.length_data) &&
            !known_address(r, &ev->disc.addr) && count_links(r) < SLOT_COUNT &&
            clock_ms() >= r->scan_at && ble_gap_disc_active() && !ble_gap_conn_active() &&
            !cooling(r,&ev->disc.addr)) {
            ble_addr_t target = ev->disc.addr;
            int rc=ble_gap_disc_cancel();
            if (!rc) rc=ble_gap_connect(r->own_type,&target,6000,NULL,gap,NULL);
            if (rc) {
                rejected(r,D_drop_link_scan);
                gauge(D_gatt_last_scan_error,(unsigned)rc);
                cooldown(r,&target,false);
                r->scan_at=clock_ms()+500;
            } else {
                r->dialing=target;
                r->outbound=true;
            }
        }
        break;
#endif
    case BLE_GAP_EVENT_CONNECT:
        if (!ev->connect.status) connected(r, ev->connect.conn_handle);
        else {
            rejected(r,D_drop_link_connect);
            gauge(D_gatt_last_connect_error,(unsigned)ev->connect.status);
#if !INBOUND_ONLY
            if (r->outbound && !ble_gap_conn_active()) {
                cooldown(r,&r->dialing,false);
                r->outbound=false;
            }
#endif
            r->scan_at=clock_ms()+500;
        }
        break;
    case BLE_GAP_EVENT_MTU:
        p = lookup(r, ev->mtu.conn_handle);
        if (p && p->phase!=RETIRING) {
            unsigned mtu=ble_att_mtu(p->conn);
            gauge(D_gatt_mtu_last,mtu);
#if !INBOUND_ONLY
            if (p->central && p->phase==WAIT_MTU && p->mtu_already) existing_mtu(r,p);
            else
#endif
            {
                if (!p->central && p->stage==UP && mtu>=MIN_VALUE+3u && mtu<=517)
                    p->stage=MTU_OK;
                check_ready(r,p);
            }
        }
        break;
    case BLE_GAP_EVENT_SUBSCRIBE:
        p = lookup(r, ev->subscribe.conn_handle);
        if (p && !p->central && ev->subscribe.attr_handle == r->local) {
            if (ev->subscribe.cur_notify && p->phase==WAIT_SUBSCRIBE && !p->notify_on) {
                p->notify_on=true;
                p->stage=NOTIFY_ON;
                hit(D_subscribed_peripheral);
                hit(D_gatt_local_notify);
                check_ready(r,p);
            } else if (!ev->subscribe.cur_notify && p->notify_on) {
                p->notify_on=false;
                hit(D_link_unsubscribed);
                retire(r,p,UNSUBSCRIBED,0);
            }
        }
        break;
    case BLE_GAP_EVENT_NOTIFY_TX:
        p = lookup(r, ev->notify_tx.conn_handle);
        if (p && !p->central && !ev->notify_tx.indication && ev->notify_tx.attr_handle == r->local)
            hit(ev->notify_tx.status ? D_notify_event_fail : D_notify_event_ok);
        break;
#if !INBOUND_ONLY
    case BLE_GAP_EVENT_NOTIFY_RX:
        hit(D_rx_notify);
        p = lookup(r, ev->notify_rx.conn_handle);
        if (p && p->central && p->value == ev->notify_rx.attr_handle)
            (void)receive(r, p, ev->notify_rx.om);
        else rejected(r, D_drop_rx_handle);
        break;
#endif
    case BLE_GAP_EVENT_DISCONNECT:
        p = lookup(r, ev->disconnect.conn.conn_handle);
        if (p) {
            hit(D_link_down);
            if (atomic_load(&r->closing) && !p->cause) p->cause=OWNER_STOP;
            record_down(r,p,(unsigned)ev->disconnect.reason);
            r->scan_at=clock_ms()+300;
        } else {
            for (unsigned i=0; i<SLOT_COUNT; ++i) {
                if (!r->denied[i].role || r->denied[i].h!=ev->disconnect.conn.conn_handle) continue;
                hit(D_gatt_collision_down);
                gauge(D_gatt_last_collision_reason,(unsigned)ev->disconnect.reason);
                bc_link_record((bc_link_result){.role=r->denied[i].role,.stage=UP,
                    .phase=RETIRING,.cause=DUPLICATE_PATH,.reason=(unsigned)ev->disconnect.reason,
                    .ms=(unsigned)(clock_ms()-r->denied[i].since)});
                sodium_memzero(&r->denied[i],sizeof r->denied[i]);
                break;
            }
        }
        break;
    default:
        break;
    }
    return 0;
}

/* All intervals in controller units of 625 us. These are local power choices.
 * Restart outside GAP callbacks to avoid cancel/restart recursion. */
static bool maintain(radio_t *r)
{
    int64_t now = clock_ms();
    for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        path_t *p = &r->links[i];
        if (p->phase==UNUSED) continue;
#if !INBOUND_ONLY
        if (p->phase!=RETIRING && now<p->deadline && p->retry_at && now>=p->retry_at)
            request(r,p);
#endif
        if (now<p->deadline || available(p)) continue;
        if (p->phase!=RETIRING) { hit(D_link_timeout); retire(r,p,SETUP_TIMEOUT,p->status); }
        else {
            /* A missed termination event must never free a live handle. */
            struct ble_gap_conn_desc d;
            if (ble_gap_conn_find(p->conn, &d)) {
                hit(D_gatt_lost_callback);
                record_down(r,p,0xffff);
            } else if (!p->retries) {
                ++p->retries;
                hit(D_gatt_term_retry);
                p->deadline=now+DISCONNECT_MS;
                terminate_link(p->conn);
            } else {
                atomic_store(&r->failed,true);
                return false;
            }
        }
    }
    bool full = count_links(r) >= SLOT_COUNT;
    if (full) {
#if !INBOUND_ONLY
        if (ble_gap_disc_active()) (void)ble_gap_disc_cancel();
#endif
        if (ble_gap_adv_active()) (void)ble_gap_adv_stop();
        return true;
    }
    bool low = r->power == SGBC_POWER_LOW, fast = r->power == SGBC_POWER_FAST;
    bool ok = true;
    if (!ble_gap_adv_active() && now >= r->adv_at) {
        struct ble_gap_adv_params a = {0};
        a.conn_mode = BLE_GAP_CONN_MODE_UND;
        a.disc_mode = BLE_GAP_DISC_MODE_GEN;
        a.itvl_min = low ? 960 : fast ? 160 : 320;
        a.itvl_max = a.itvl_min + 32;
        if (ble_gap_adv_start(r->own_type, NULL, BLE_HS_FOREVER, &a, gap, NULL)) {
            r->adv_at = now + 250;
            ok = false;
        }
    }
#if !INBOUND_ONLY
    if (!ble_gap_disc_active() && !ble_gap_conn_active() && now >= r->scan_at) {
        struct ble_gap_disc_params d = {0};
        d.passive = 1;
        d.itvl = low ? 640 : 160;
        d.window = low ? 24 : fast ? 80 : 32;
        if (ble_gap_disc(r->own_type, BLE_HS_FOREVER, &d, gap, NULL)) {
            r->scan_at = now + 250;
            ok = false;
        }
    }
#endif
    return ok;
}

static void reset_host(int reason)
{
    gauge(D_gatt_host_reset,(unsigned)reason);
    radio_t *r = opened();
    if (r) atomic_store(&r->failed, true);
}

static void sync_host(void)
{
    radio_t *r = opened();
    if (!r) return;
    struct ble_hs_adv_fields f = {0};
    f.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    f.uuids128 = &service_uuid;
    f.num_uuids128 = 1;
    f.uuids128_is_complete = 1;
    if (!r->local || r->synced || ble_hs_util_ensure_addr(0) ||
        ble_hs_id_infer_auto(0, &r->own_type) || ble_gap_adv_set_fields(&f) ||
        !maintain(r)) {
        atomic_store(&r->failed, true);
        return;
    }
    r->synced = true;
    atomic_store(&r->ready, true);
}

/* Bound each pass even if the worker refills the ring immediately. */
static void drain(radio_t *r)
{
    for (unsigned i = 0; i < TX_DEPTH; ++i) {
        unsigned head = atomic_load(&r->head);
        if (head == atomic_load(&r->tail) || atomic_load(&r->closing)) break;
        tx_t *t = &r->tx[head % TX_DEPTH];
        path_t *p = &r->links[t->slot];
        bool sent = false;
        unsigned kind = t->tag & BC_TAG_MASK;
        if (!t->tried) { hit(D_tx_dequeued); t->tried = 1; }
        bc_diag_index reason = D_drop_tx_stale;
        bool current = p->generation == t->generation && p->phase == USABLE;
        if (current && (t->tag & BC_FIRST)) p->train_ok = true;
        if (!current) reason = D_drop_tx_stale;
        else if (clock_ms() >= t->expiry) reason = D_drop_tx_deadline;
        else if (t->len > available(p)) reason = D_drop_tx_mtu;
        else if (kind == BC_TAG_PUB && !p->announced) reason = D_drop_tx_no_ann;
        else if (kind && !p->train_ok) reason = D_drop_tx_train;
        else {
            int rc;
#if !INBOUND_ONLY
            if (p->central) {
                hit(D_write_attempt);
                rc = ble_gattc_write_no_rsp_flat(p->conn, p->value, t->bytes, t->len);
            } else
#endif
            {
                struct os_mbuf *om = ble_hs_mbuf_from_flat(t->bytes, t->len);
                /* NimBLE consumes the notification buffer even on failure. */
                if (om) hit(D_notify_attempt);
                rc = om ? ble_gatts_notify_custom(p->conn, r->local, om) : BLE_HS_ENOMEM;
            }
            if (rc) gauge(D_tx_last_error, (unsigned)rc);
            if (rc == BLE_HS_ENOMEM || rc == BLE_HS_EBUSY || rc == BLE_HS_EAGAIN) {
                hit(D_tx_retry);
                break;
            }
            sent = rc == 0;
            reason = p->central ? D_drop_tx_gatt_write : D_drop_tx_gatt_notify;
        }
        if (!sent) {
            if (current && kind) p->train_ok = false;
            if (t->tag & BC_ACK) pv_hit(PV_ack_submit_fail);
            rejected(r, reason);
        } else {
            hit(p->central ? D_write_submit : D_notify_submit);
            if (t->tag & BC_SPLIT) hit(D_tx_fragment_submit);
            /* The worker serializes all parts per link. Completion here means
             * every part was accepted by the host, never remote receipt. */
            if (t->tag & BC_LAST) {
                if (t->tag & BC_ACK) pv_hit(PV_ack_submit);
                if (kind == BC_TAG_ANN) { p->announced = true; p->stage=ANN_SENT; hit(D_tx_ann_complete); }
                if (kind == BC_TAG_PUB) { p->stage=PUBLIC_SENT; hit(D_tx_pub_complete); }
                if (kind == BC_TAG_PRIVATE) { p->stage=PRIVATE_SENT; hit(D_tx_private_complete); }
            }
        }
        sodium_memzero(t, sizeof *t);
        atomic_store(&r->head, (head + 1u) % TX_CYCLE);
    }
}

static void pump(struct ble_npl_event *ev)
{
    (void)ev;
    radio_t *r = atomic_load(&active);
    if (!r) return;
    if (atomic_load(&r->closing)) {
        /* After the second startup event, nimble_port_run is servicing its
         * queue. No ATT submission is allowed once the barrier completes. */
        if (ble_hs_is_enabled()) atomic_store(&r->quiescent, true);
        return;
    }
    if (!r->synced || atomic_load(&r->failed)) return;
    if (!maintain(r)) {
        rejected(r, D_drop_link_maintain);
        if (++r->failures >= 20) atomic_store(&r->failed, true);
#if INBOUND_ONLY
    } else if (ble_gap_adv_active() || count_links(r)) {
#else
    } else if (ble_gap_adv_active() && (ble_gap_disc_active() || ble_gap_conn_active())) {
#endif
        r->failures = 0;
    }
    if (!atomic_load(&r->failed)) drain(r);
}

static void schedule(radio_t *r)
{
    /* Duplicate event posts coalesce. A full NPL queue can lose a wakeup.
     * The next worker poll retries the wakeup without duplicating a value. */
    ble_npl_eventq_put(nimble_port_get_dflt_eventq(), &r->pump);
}

static void run_host(void *unused)
{
    (void)unused;
    radio_t *r = atomic_load(&active);
    nimble_port_run();
    atomic_store(&r->exited, true);
    /* esp_nimble_disable owns deletion. No access to r after publication. */
    for (;;) vTaskDelay(portMAX_DELAY);
}

static radio_t *context(bc_radio_t *storage)
{
    return storage ? (radio_t *)(void *)storage->data : NULL;
}

bool bc_radio_start(bc_radio_t *storage, sgbc_power_t power, bc_radio_rx_t rx, void *ctx)
{
    radio_t *r = context(storage);
    if (!r || !rx || (unsigned)power > SGBC_POWER_FAST || atomic_load(&active)) return false;
    memset(r, 0, sizeof *r);
    atomic_init(&r->ready, false);
    atomic_init(&r->failed, false);
    atomic_init(&r->closing, false);
    atomic_init(&r->quiescent, false);
    atomic_init(&r->exited, false);
    atomic_init(&r->head, 0);
    atomic_init(&r->tail, 0);
    atomic_init(&r->drops, 0);
    for (unsigned i = 0; i < BC_RADIO_LINKS; ++i) atomic_init(&r->published[i], 0);
    r->rx = rx;
    r->owner = ctx;
    r->power = power;
    atomic_store(&active, r);
#if CONFIG_IDF_TARGET_ESP32P4
    if (!inspect_cp().ready) return false;
#endif
    if (nimble_port_init() != ESP_OK) return false;
    r->port_up = true;
#if CONFIG_IDF_TARGET_ESP32P4
    r->controller = true;
    if (!controller_open()) return false;
#endif
    ble_hs_cfg.reset_cb = reset_host;
    ble_hs_cfg.sync_cb = sync_host;
    ble_svc_gap_init();
    if (ble_svc_gap_device_name_set("")) return false;
    ble_svc_gatt_init();
    r->chrs[0] = (struct ble_gatt_chr_def){
        .uuid = &data_uuid.u, .access_cb = access_value, .val_handle = &r->local,
        .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE |
                 BLE_GATT_CHR_F_WRITE_NO_RSP | BLE_GATT_CHR_F_NOTIFY
    };
    r->svcs[0] = (struct ble_gatt_svc_def){
        .type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = &service_uuid.u,
        .characteristics = r->chrs
    };
    if (ble_gatts_count_cfg(r->svcs) || ble_gatts_add_svcs(r->svcs)) return false;
    ble_npl_event_init(&r->pump, pump, NULL);
    r->event_up = true;
    /* Use the error-returning API. The convenience wrapper aborts on OOM. */
    if (esp_nimble_enable(run_host) != ESP_OK) return false;
    r->task_up = true;
    return true;
}

bool bc_radio_poll(bc_radio_t *storage, bc_radio_view_t *view)
{
    if (!view) return false;
    *view = (bc_radio_view_t){0};
    radio_t *r = context(storage);
    if (!r || opened() != r || !r->task_up || atomic_load(&r->exited)) return false;
#if CONFIG_IDF_TARGET_ESP32P4
    if (!link_active()) return false;
#endif
    view->ready = atomic_load(&r->ready);
    if (view->ready) schedule(r);
    for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        unsigned v = atomic_load(&r->published[i]);
        view->link[i].generation = v >> GENERATION_SHIFT;
        view->link[i].budget = v & BUDGET_MASK;
        view->link[i].central = (v & CENTRAL_BIT) != 0;
    }
    unsigned clients = 0, servers = 0;
    for (unsigned i=0; i<SLOT_COUNT; ++i) if (view->link[i].budget) {
        if (view->link[i].central) ++clients;
        else ++servers;
    }
    gauge(D_ready_central,clients);
    gauge(D_ready_peripheral,servers);
    view->drops = atomic_load(&r->drops);
    return !atomic_load(&r->failed);
}

bc_tx_result_t bc_radio_send(bc_radio_t *storage, unsigned slot, uint32_t generation,
                             const uint8_t *value, size_t len)
{
    return bc_radio_post(storage, slot, generation, value, len, 0);
}

bc_tx_result_t bc_radio_post(bc_radio_t *storage, unsigned slot, uint32_t generation,
                             const uint8_t *value, size_t len, unsigned tag)
{
    radio_t *r = context(storage);
    if (!r || !value || !len || len > ATT_CAP || slot >= SLOT_COUNT || !generation ||
        opened() != r || !atomic_load(&r->ready) || atomic_load(&r->exited)) { hit(D_tx_unavailable); return BC_TX_DROP; }
    unsigned desc = atomic_load(&r->published[slot]);
    if ((desc >> GENERATION_SHIFT) != generation || (desc & BUDGET_MASK) < len) {
        hit(D_tx_generation); return BC_TX_DROP;
    }
    unsigned tail = atomic_load(&r->tail);
    /* Each cursor runs through two complete laps, so wrap preserves cell
     * selection and distinguishes a full ring from an empty one. */
    if ((tail + TX_CYCLE - atomic_load(&r->head)) % TX_CYCLE >= TX_DEPTH) { hit(D_tx_busy); return BC_TX_BUSY; }
    tx_t *t = &r->tx[tail % TX_DEPTH];
    t->slot = slot;
    t->tag = (uint8_t)tag;
    t->tried = 0;
    hit(D_tx_accepted);
    t->generation = generation;
    t->len = (uint16_t)len;
    t->expiry = clock_ms() + ACCEPT_MS;
    memcpy(t->bytes, value, len);
    atomic_store(&r->tail, (tail + 1u) % TX_CYCLE);
    schedule(r);
    return BC_TX_OK;
}

bool bc_radio_stop(bc_radio_t *storage)
{
    radio_t *r = context(storage);
    if (!r) return false;
    if (atomic_load(&active) != r) return atomic_load(&active) == NULL;
    atomic_store(&r->closing, true);
    if (r->task_up) {
        if (!r->stop_sent && !atomic_load(&r->exited)) {
            for (unsigned i = 0; i < 20 && !atomic_load(&r->quiescent); ++i) {
                schedule(r);
                vTaskDelay(1);
            }
            if (!atomic_load(&r->quiescent)) return false;
#if !INBOUND_ONLY
            if (ble_gap_disc_active()) (void)ble_gap_disc_cancel();
            if (ble_gap_conn_active()) (void)ble_gap_conn_cancel();
#endif
            if (ble_gap_adv_active()) (void)ble_gap_adv_stop();
            if (nimble_port_stop()) return false;
            r->stop_sent = true;
        }
        for (unsigned i = 0; i < 20 && !atomic_load(&r->exited); ++i) vTaskDelay(1);
        if (!atomic_load(&r->exited) || esp_nimble_disable() != ESP_OK) return false;
        /* The host task is gone. Label any unreported outcomes explicitly. */
        for (unsigned i=0; i<SLOT_COUNT; ++i) {
            path_t *p=&r->links[i];
            if (p->phase==UNUSED) continue;
            if (!p->cause) p->cause=OWNER_STOP;
            hit(D_gatt_lost_callback);
            record_down(r,p,0xffff);
        }
        r->task_up = false;
    }
#if CONFIG_IDF_TARGET_ESP32P4
    if (r->controller && !controller_close()) return false;
    r->controller = false;
#endif
    if (r->event_up) {
        ble_npl_event_deinit(&r->pump);
        r->event_up = false;
    }
    if (r->port_up && nimble_port_deinit() != ESP_OK) return false;
    unsigned remaining = (atomic_load(&r->tail)+TX_CYCLE-atomic_load(&r->head))%TX_CYCLE;
    while (remaining--) hit(D_drop_tx_shutdown);
    gauge(D_ready_central,0);
    gauge(D_ready_peripheral,0);
    atomic_store(&active, NULL);
    sodium_memzero(storage, sizeof *storage);
    return true;
}

// SPDX-License-Identifier: AGPL-3.0-only
/* T-Deck Plus. USB accepts bounded lab commands. Output is states and counts
 * only. The component worker never touches the console or the display. */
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
static atomic_uint peer_events, incoming[2], delivered[SGBC_FAILED + 1];
static atomic_uint expected, matches, mismatches;
static atomic_uint unexpected[2], consumed_expectations;
/* Published by the console before arming. Only the worker consumes it. */
static uint8_t expected_peer[32];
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

static void peer_event(const sgbc_peer_t *peer, sgbc_peer_event_t event)
{
    (void)peer;
    (void)event;
    ++peer_events;
}

static void delivery_event(uint64_t id, sgbc_delivery_t result)
{
    (void)id;
    if ((unsigned)result <= SGBC_FAILED) ++delivered[result];
}

/* Wire text for the UTF-8 test is seven bytes. Short numeric tests use repeated
 * ASCII A. No serial bytes are ever used as message text. */
static const char multibyte[] = "Gr\xc3\xbc\xc3\x9f" "e";
static const char decomposed[] = "Gru\xcc\x88\xc3\x9f" "e";
_Static_assert(sizeof multibyte == 8 && sizeof decomposed == 9, "UTF-8 fixture sizes");
enum { UTF8_CASE = SGBC_PUBLIC_MAX + 1, NFD_CASE = SGBC_PUBLIC_MAX + 2, TRAIN_CASE, PRIVATE = 1u << 16 };

static void message_event(const sgbc_message_t *msg)
{
    unsigned kind = msg->is_private ? 1u : 0u;
    ++incoming[kind];
    unsigned test = atomic_load(&expected);
    if (!test || !!(test & PRIVATE) != msg->is_private ||
        sodium_memcmp(expected_peer, msg->peer_fp, sizeof expected_peer)) {
        if (kind || (test & PRIVATE))
            pv_hit(!test ? PV_fixture_unarmed :
                   !!(test & PRIVATE) != msg->is_private ? PV_fixture_other_kind : PV_fixture_wrong_peer);
        ++unexpected[kind];
        return;
    }
    if (!atomic_compare_exchange_strong(&expected, &test, 0u)) {
        ++unexpected[kind];
        return;
    }
    ++consumed_expectations;
    unsigned code = test & ~PRIVATE;
    bool ok;
    unsigned wanted = code;
    if (code == TRAIN_CASE) {
        wanted = kind ? NX_PRIVATE : NX_PUBLIC;
        ok = msg->text_len == wanted && nx_fixture(NULL,msg->text,wanted);
    } else if (code == UTF8_CASE || code == NFD_CASE) {
        wanted = code == UTF8_CASE ? sizeof multibyte - 1 : sizeof decomposed - 1;
        ok = msg->text_len == wanted &&
             !sodium_memcmp(msg->text, code == UTF8_CASE ? multibyte : decomposed, wanted);
    } else {
        unsigned diff = 0;
        if (msg->text_len == code)
            for (size_t i = 0; i < code; ++i) diff |= (unsigned char)msg->text[i] ^ 'A';
        ok = msg->text_len == code && !diff;
    }
    if (kind) {
        /* Observe both spellings independently. Only the armed bytes pass. */
        if (msg->text_len == sizeof multibyte - 1 &&
            !sodium_memcmp(msg->text, multibyte, sizeof multibyte - 1)) pv_hit(PV_fixture_nfc);
        if (msg->text_len == sizeof decomposed - 1 &&
            !sodium_memcmp(msg->text, decomposed, sizeof decomposed - 1)) pv_hit(PV_fixture_nfd);
        if (ok && code <= SGBC_PRIVATE_MAX) pv_hit(PV_fixture_ascii);
        if (!ok) pv_hit(msg->text_len == wanted ? PV_fixture_bytes : PV_fixture_length);
    }
    if (ok) ++matches;
    else ++mismatches;
}

static const sgbc_host_t host = {
    .load = load_record, .store = store_record, .wipe_all = clear_record,
    .on_peer = peer_event, .on_message = message_event, .on_delivery = delivery_event,
    .on_state = state_event, .on_wipe = wipe_event, .mem_request = reserve,
    .mem_release = unreserve, .utc_ms = utc_ms, .entropy_ready = entropy,
    .ble_claim = claim, .ble_release = release
};

/* Console owner only. Sample without resetting the system heap monitor. */
static struct { size_t baseline, low, block_low; } pools[POOLS];
static uint8_t selected[32];
static bool selected_valid;
#include "lab.inc"

static void forget(void)
{
    sodium_memzero(selected, sizeof selected);
    selected_valid = false;
}

static void sample(bool reset, bool report)
{
    for (unsigned i = 0; i < POOLS; ++i) {
        multi_heap_info_t p;
        heap_caps_get_info(&p, caps[i]);
        if (reset) pools[i].baseline = p.total_free_bytes;
        if (reset || p.total_free_bytes < pools[i].low) pools[i].low = p.total_free_bytes;
        if (reset || p.largest_free_block < pools[i].block_low)
            pools[i].block_low = p.largest_free_block;
        if (report)
            printf("MEM pool=%u baseline=%zu free=%zu sampled_peak=%zu boot_low=%zu "
                   "largest=%zu largest_min=%zu grants=%u\n",
                   i, pools[i].baseline, p.total_free_bytes, pools[i].baseline - pools[i].low,
                   p.minimum_free_bytes, p.largest_free_block, pools[i].block_low,
                   atomic_load(&grants[i]));
    }
}

static int report(void)
{
    sgbc_stats_t s;
    int result = sgbc_stats(&s);
    if (result != SGBC_OK) return result;
    printf("STATE state=%u pending=%u lease=%u wiping=%u wiped=%u wipe_errors=%u "
           "blocked=%u failures=%u faults=%u links=%zu peers=%zu events=%u\n",
           (unsigned)s.state, (unsigned)atomic_load(&pending), (unsigned)atomic_load(&claimed),
           (unsigned)atomic_load(&wiping), atomic_load(&erased), atomic_load(&wipe_failures),
           atomic_load(&blocked), atomic_load(&failures), atomic_load(&faults),
           s.links, s.peers, atomic_load(&peer_events));
    printf("RADIO in=%" PRIu64 " out=%" PRIu64 " relayed=%" PRIu64 " dropped=%" PRIu64
           " duplicates=%" PRIu64 " full=%" PRIu64 "\n",
           s.packets_in, s.packets_out, s.packets_relayed, s.packets_dropped,
           s.duplicates, s.queue_full);
    printf("TEST public=%u private=%u armed=%u matched=%u mismatched=%u "
           "unexpected_public=%u unexpected_private=%u consumed=%u "
           "queued=%u sent=%u delivered=%u read=%u failed=%u\n",
           atomic_load(&incoming[0]), atomic_load(&incoming[1]), atomic_load(&expected) != 0u ? 1u : 0u,
           atomic_load(&matches), atomic_load(&mismatches), atomic_load(&unexpected[0]),
           atomic_load(&unexpected[1]), atomic_load(&consumed_expectations),
           atomic_load(&delivered[SGBC_QUEUED]),
           atomic_load(&delivered[SGBC_SENT]), atomic_load(&delivered[SGBC_DELIVERED]),
           atomic_load(&delivered[SGBC_READ]), atomic_load(&delivered[SGBC_FAILED]));
    printf("TASK worker_stack_low=%zu console_stack_low=%zu internal_peak=%zu external_peak=%zu\n",
           s.stack_free_min, (size_t)uxTaskGetStackHighWaterMark(NULL), s.internal_peak, s.psram_peak);
    sample(false, true);
    return SGBC_OK;
}

static uint32_t decimal(const char *s, uint32_t max)
{
    uint32_t n = 0;
    if (*s == '0') return 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') return 0;
        unsigned digit = (unsigned)(*s - '0');
        if (n > max / 10u || (n == max / 10u && digit > max % 10u)) return 0;
        n = n * 10u + digit;
    }
    return n;
}

static int begin(const char *time, bool relay, bool millis)
{
    size_t digits = millis ? 13u : 10u;
    if (strlen(time) != digits) return SGBC_INVALID;
    uint64_t now = 0;
    for (size_t i=0; i<digits; ++i) {
        if (time[i]<'0' || time[i]>'9') return SGBC_INVALID;
        now = now*10u + (unsigned)(time[i]-'0');
    }
    if (!millis) now *= 1000u;
    if (now < UINT64_C(1767225600000) || now >= UINT64_C(4102444800000)) return SGBC_INVALID;
    if (atomic_load(&pending) || atomic_load(&wiping) || atomic_load(&claimed)) return SGBC_BUSY;
    forget();
    atomic_store(&expected, 0);
    bc_diag_reset();
    lab_reset();
    anchor_ms = now;
    anchor_us = esp_timer_get_time();
    sgbc_config_t config = {.nickname = "Lab", .relay = relay, .public_history = relay,
                            .power = SGBC_POWER_BALANCED, .priority = 4};
    sample(true, false);
    bm_begin();
    atomic_store(&pending, true);
    int rc = sgbc_start(&host, &config);
    if (rc) { bm_invalidate(); atomic_store(&pending, false); }
    return rc;
}

/* Match against one coherent snapshot without a large internal stack object. */
static int compare_peer(const uint8_t wanted[32])
{
    size_t bytes = SGBC_MAX_PEERS * sizeof(sgbc_peer_t);
    if (!reserve(bytes, false)) return SGBC_NO_MEMORY;
    sgbc_peer_t *list = heap_caps_malloc(bytes, caps[EXTERNAL]);
    if (!list) { unreserve(bytes, false); return SGBC_NO_MEMORY; }
    size_t count = 0;
    int rc = sgbc_peers(list, SGBC_MAX_PEERS, &count);
    bool active = false, proof = false;
    if (!rc) {
        for (size_t i = 0; i < count; ++i) {
            if (!sodium_memcmp(list[i].fingerprint, wanted, 32)) {
                memcpy(selected, wanted, 32);
                selected_valid = true;
                active = list[i].session_active;
                proof = list[i].signing_proof;
            }
        }
        printf("PEER match=%u session=%u proof=%u\n", (unsigned)selected_valid,
               (unsigned)active, (unsigned)proof);
    }
    sodium_memzero(list, bytes);
    heap_caps_free(list);
    unreserve(bytes, false);
    return rc;
}

static int compare(const char *hex, bool self)
{
    uint8_t fp[32] = {0}, own[32] = {0};
    if (!self) forget();
    int rc = SGBC_INVALID;
    if (strlen(hex) == 64 && !sodium_hex2bin(fp, sizeof fp, hex, 64, NULL, NULL, NULL)) {
        if (self) {
            rc = sgbc_fingerprint_self(own);
            if (!rc) printf("SELF match=%u\n", sodium_memcmp(own, fp, 32) == 0 ? 1u : 0u);
        } else {
            rc = compare_peer(fp);
        }
    }
    sodium_memzero(fp, sizeof fp);
    sodium_memzero(own, sizeof own);
    return rc;
}

static unsigned fixture(const char *s, bool direct)
{
    if (!strcmp(s, "train")) return TRAIN_CASE;
    if (!strcmp(s, "utf8")) return UTF8_CASE;
    if (direct && !strcmp(s, "nfd")) return NFD_CASE;
    return decimal(s, direct ? SGBC_PRIVATE_MAX : SGBC_PUBLIC_MAX);
}

static int send_fixture(const char *s, bool direct, bool only)
{
    unsigned n = fixture(s, direct);
    if (!n) return SGBC_INVALID;
    sgbc_peer_t one[2] = {0};
    int rc = SGBC_OK;
    if (only) {
        size_t count = 0;
        rc = sgbc_peers(one, 2, &count);
        if (!rc && count != 1) rc = SGBC_UNKNOWN_PEER;
    } else if (direct && !selected_valid) {
        rc = SGBC_UNKNOWN_PEER;
    }
    if (!rc) {
        char msg[SGBC_PUBLIC_MAX + 1u];
        if (n == TRAIN_CASE) nx_fixture(msg,NULL,direct ? NX_PRIVATE : NX_PUBLIC);
        else if (n == UTF8_CASE) memcpy(msg, multibyte, sizeof multibyte);
        else if (n == NFD_CASE) memcpy(msg, decomposed, sizeof decomposed);
        else { memset(msg, 'A', n); msg[n] = 0; }
        uint64_t id = 0;
        rc = direct ? sgbc_send_private(only ? one[0].fingerprint : selected, msg, &id)
                    : sgbc_send_public(msg, &id);
        sodium_memzero(msg, sizeof msg);
        sodium_memzero(&id, sizeof id);
    }
    sodium_memzero(one, sizeof one);
    return rc;
}

/* Console-owned boot totals. The first hard error still stops BLE immediately. */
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
#ifdef ESP_PLATFORM
/* Pure counting under the allocator lock. No output, allocation or addresses. */
static bool sizes(walker_heap_into_t h, walker_block_info_t b, void *ctx)
{
    (void)h;
    uint16_t *bins=ctx;
    if (b.used) ++bins[b.size>1024 ? 257 : (b.size+3)/4];
    return true;
}
static void blocks(void)
{
    uint16_t bins[258]={0};
    multi_heap_info_t p;
    heap_caps_get_info(&p,caps[INTERNAL]);
    heap_caps_walk(caps[INTERNAL],sizes,bins);
    printf("BLOCKS %u %u %u %u\n",(unsigned)p.total_allocated_bytes,
           (unsigned)p.allocated_blocks,(unsigned)p.free_blocks,(unsigned)p.largest_free_block);
    for (unsigned i=0;i<258;i+=12) {
        printf("BIN %u",i);
        for (unsigned j=i;j<258 && j<i+12;++j) printf(" %u",(unsigned)bins[j]);
        printf("\n");
    }
}
#endif
static int command(const char *line)
{
    if (!strcmp(line,"xdiag")) {
        for (unsigned i=0;i<NX_COUNT;i+=8) {
            printf("XDIAG %u",i);
            for (unsigned j=i;j<i+8;++j) printf(" %u",atomic_load(&nx_metrics[j]));
            printf("\n");
        }
        printf("USB %u %u %u %u %u %u %u %u\n",usb.errors,usb.eio,usb.bursts,
               usb.last,usb.streak,usb.longest,usb.recovered_ms,usb.poll_gap_ms);
        return SGBC_OK;
    }
#ifdef ESP_PLATFORM
    if (!strcmp(line,"blocks")) {
        if (atomic_load(&pending) || atomic_load(&claimed) || atomic_load(&wiping))
            return SGBC_BUSY;
        blocks();
        return SGBC_OK;
    }
#endif
    if (!strcmp(line, "heap")) {
        if (atomic_load(&pending) || atomic_load(&claimed) || atomic_load(&wiping))
            return SGBC_BUSY;
        return bm_report();
    }
#if CONFIG_SGBC_TEST_INBOUND_ONLY
    if (!strcmp(line, "profile")) {
        puts("PROFILE inbound_only=1 links=1");
        return SGBC_OK;
    }
#endif
    if (!strcmp(line, "status")) return report();
    if (!strcmp(line, "clock")) {
        printf("CLOCK utc=%" PRIu64 " ann=%" PRIu64 " pub=%" PRIu64 "\n",
               utc_ms(), bc_stamp_read(false), bc_stamp_read(true));
        return SGBC_OK;
    }
    if (!strcmp(line, "gatt")) {
        for (unsigned i=0; i<BC_GATT_ROWS; ++i) {
            bc_link_result x=bc_link_read(i);
            printf("GATT %u %u %u %u %u %u %u %u\n",x.seq,x.role,x.stage,x.phase,
                   x.cause,x.status,x.reason,x.ms);
        }
        return SGBC_OK;
    }
    if (!strcmp(line, "pdiag")) {
        for (unsigned pos=0; pos<PV_COUNT; pos+=8) {
            printf("PDIAG v=1 pos=%u", pos);
            for (unsigned i=pos; i<PV_COUNT && i<pos+8; ++i)
                printf(" %u", atomic_load(&pv_metrics[i]));
            printf("\n");
        }
        return SGBC_OK;
    }
    if (!strcmp(line, "diag")) {
        for (unsigned pos=0; pos<D_COUNT; pos+=8) {
            printf("DIAG pos=%u",pos);
            for (unsigned i=pos; i<D_COUNT && i<pos+8; ++i)
                printf(" %u",atomic_load(&bc_metrics[i]));
            printf("\n");
        }
        return SGBC_OK;
    }
    if (!strncmp(line, "startms ", 8)) return begin(line + 8, false, true);
    if (!strncmp(line, "start ", 6)) return begin(line + 6, false, false);
    if (!strncmp(line, "relay ", 6)) return begin(line + 6, true, false);
    if (!strcmp(line, "stop")) { hit(D_gatt_stop_request); forget(); return sgbc_stop(); }
    if (!strcmp(line, "wipe")) {
        forget();
        if (atomic_exchange(&wiping, true)) return SGBC_BUSY;
        int rc = sgbc_wipe();
        if (rc) atomic_store(&wiping, false);
        return rc;
    }
    if (!atomic_load(&pending) || atomic_load(&wiping)) return SGBC_INACTIVE;
    if (!strncmp(line,"media ",6))return lab_cmd(line+6);
    if (!strncmp(line, "peer ", 5)) return compare(line + 5, false);
    if (!strncmp(line, "self ", 5)) return compare(line + 5, true);
    if (!strncmp(line, "private ", 8)) return send_fixture(line + 8, true, false);
    if (!strncmp(line, "private-one ", 12)) return send_fixture(line + 12, true, true);
    if (!strncmp(line, "public ", 7)) return send_fixture(line + 7, false, false);
    if (!strcmp(line, "pressure on")) return sgbc_set_pressure(true);
    if (!strcmp(line, "pressure off")) return sgbc_set_pressure(false);
    bool direct = !strncmp(line, "expect private ", 15);
    if (direct || !strncmp(line, "expect public ", 14)) {
        unsigned n = fixture(line + (direct ? 15 : 14), direct);
        if (!n) return SGBC_INVALID;
        if (!selected_valid) return SGBC_UNKNOWN_PEER;
        if (atomic_load(&expected)) return SGBC_BUSY;
        memcpy(expected_peer, selected, sizeof expected_peer);
        atomic_store(&expected, n | (direct ? PRIVATE : 0u));
        return SGBC_OK;
    }
    return SGBC_INVALID;
}

typedef struct {
    char text[80];
    size_t used;
    bool discard;
    int64_t last;
} input_t;

static void reject(input_t *input)
{
    sodium_memzero(input, sizeof *input);
    input->discard = true;
}

static void ingest(input_t *in, unsigned char c, int64_t now)
{
    if (c == '\n' || c == '\r') {
        if (in->used || in->discard) {
            int rc = in->discard ? SGBC_INVALID : command(in->text);
            sodium_memzero(in, sizeof *in);
            printf("RESULT status=%d\n", rc);
        }
    } else if (c < 32 || c > 126 || in->used >= sizeof in->text - 1u) {
        reject(in);
    } else if (!in->discard) {
        in->text[in->used++] = (char)c;
        in->last = now;
    }
}

void app_main(void)
{
    input_t input = {0};
    unsigned char bytes[96];
    setvbuf(stdout, NULL, _IONBF, 0);
    /* IDF 6.1.1 driverless USB VFS only samples its hardware FIFO on
     * prefetch. With O_NONBLOCK the empty driver ring count masks input.
     * With flags clear the driverless prefetch polls once, without waiting.
     * This standalone image must never install the interrupt driver. */
    if (usb_serial_jtag_is_driver_installed() || fcntl(STDIN_FILENO, F_SETFL, 0) < 0) {
        puts("CONSOLE ready=0");
        return;
    }
    puts("CONSOLE ready=1");
    sample(true, false);
    for (;;) {
        if (!atomic_load(&pending) && selected_valid) forget();
        int64_t now = esp_timer_get_time();
        if (input.used && now - input.last >= INT64_C(60000000)) reject(&input);
        if (usb_serial_jtag_is_driver_installed()) {
            sodium_memzero(&input, sizeof input);
            forget();
            if (atomic_load(&pending)) { hit(D_gatt_driver_error); (void)sgbc_stop(); }
            puts("CONSOLE ready=0");
            return;
        }
        ssize_t got = read(STDIN_FILENO, bytes, sizeof bytes);
        if (usb_fault(got<0 ? errno : 0,now)) {
            if (usb.streak==1) {
                unsigned read_error=usb.last;
                sodium_memzero(&input, sizeof input);
                forget();
                if (atomic_load(&pending)) { gauge(D_gatt_usb_error,read_error); (void)sgbc_stop(); }
            }
        } else if (got > 0) {
            for (ssize_t i = 0; i < got; ++i) ingest(&input, bytes[i], now);
        }
        sodium_memzero(bytes, sizeof bytes);
        sample(false, false);
        /* Driverless VFS returns at most one new byte per read. */
        vTaskDelay(got > 0 ? 1 : pdMS_TO_TICKS(20));
    }
}

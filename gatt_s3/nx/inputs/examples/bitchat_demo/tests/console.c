// SPDX-License-Identifier: AGPL-3.0-only
/* Linux-only test. Real libsodium, fake SDK services and host API. */
#ifdef ESP_PLATFORM
#error "Run on Linux only"
#endif
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks;
#define CHECK(test) do { ++checks; if (!(test)) { \
    fprintf(stderr, "demo failed line=%d\n", __LINE__); exit(1); } } while (0)
#define CONFIG_IDF_TARGET_ESP32S3 1
#define CONFIG_SGBC_TEST_INBOUND_ONLY 1
#define CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG 1
#define CONFIG_VFS_SUPPORT_IO 1
#define CONFIG_SGBC_SERVICE 1
#define CONFIG_BT_CONTROLLER_ENABLED 1
#define CONFIG_BT_NIMBLE_LOG_LEVEL 4
#define CONFIG_ESP_SYSTEM_PANIC_SILENT_REBOOT 1
#define CONFIG_ESP_COREDUMP_ENABLE_TO_NONE 1
#define MALLOC_CAP_8BIT 1
#define MALLOC_CAP_INTERNAL 2
#define MALLOC_CAP_SPIRAM 4
#define ESP_BT_CONTROLLER_STATUS_IDLE 0
#define ESP_BT_CONTROLLER_STATUS_ENABLED 2
#define PSA_SUCCESS 0
#define pdMS_TO_TICKS(n) (n)
#define crypto_secretbox_KEYBYTES 32
#define crypto_secretbox_NONCEBYTES 24
#define crypto_secretbox_MACBYTES 16

int sodium_init(void);
int sodium_memcmp(const void *, const void *, size_t);
void sodium_memzero(void *, size_t);
int sodium_hex2bin(unsigned char *, size_t, const char *, size_t, const char *, size_t *, const char **);
void randombytes_buf(void *, size_t);
int crypto_secretbox_easy(unsigned char *, const unsigned char *, unsigned long long,
                          const unsigned char *, const unsigned char *);
int crypto_secretbox_open_easy(unsigned char *, const unsigned char *, unsigned long long,
                               const unsigned char *, const unsigned char *);

static unsigned sent, attempted, radio;
static bool rng_error, alloc_error;
typedef struct { size_t total_free_bytes, minimum_free_bytes, largest_free_block; } multi_heap_info_t;
static void heap_caps_get_info(multi_heap_info_t *p, uint32_t cap)
{
    (void)cap;
    *p = (multi_heap_info_t){150000, 90000, 64000};
}
static int64_t timer_us = 2000000;
static int64_t esp_timer_get_time(void) { return timer_us; }
static unsigned esp_bt_controller_get_status(void) { return radio; }
static void *heap_caps_malloc(size_t n, unsigned c)
{
    return c == 5 && !alloc_error ? malloc(n) : NULL;
}
static void heap_caps_free(void *p) { free(p); }
static unsigned uxTaskGetStackHighWaterMark(void *p) { (void)p; return 123; }
static void vTaskDelay(int ticks) { (void)ticks; }
static int psa_generate_random(uint8_t *out, size_t n)
{
    if (rng_error) return -1;
    randombytes_buf(out, n);
    return 0;
}
static bool usb_serial_jtag_is_driver_installed(void) { return false; }
static unsigned emitted;
static int sink(const char *fmt, ...)
{
    if (strstr(fmt, "%s") || strstr(fmt, "%p") || strstr(fmt, "%c")) exit(2);
    emitted++;
    return 0;
}
#define printf sink
#include "../main/main.c"
#undef printf
static size_t available;

int sgbc_start(const sgbc_host_t *h, const sgbc_config_t *c)
{
    CHECK(c->relay == c->public_history && h->ble_claim() && !h->ble_claim());
    CHECK(h->utc_ms() == UINT64_C(1800000000000));
    CHECK(!h->entropy_ready());
    ++attempted;
    radio = ESP_BT_CONTROLLER_STATUS_ENABLED;
    CHECK(h->entropy_ready());
    h->on_state(SGBC_RUNNING);
    return SGBC_OK;
}
int sgbc_stop(void)
{
    radio = ESP_BT_CONTROLLER_STATUS_IDLE;
    if (atomic_load(&claimed)) host.ble_release();
    host.on_state(SGBC_OFF);
    return SGBC_OK;
}
int sgbc_wipe(void) { sgbc_stop(); host.on_wipe(!host.wipe_all()); return SGBC_OK; }
int sgbc_stats(sgbc_stats_t *s) { *s = (sgbc_stats_t){0}; return SGBC_OK; }
int sgbc_set_pressure(bool state) { (void)state; return SGBC_OK; }
int sgbc_fingerprint_self(uint8_t fp[32]) { memset(fp, 0xab, 32); return SGBC_OK; }
int sgbc_peers(sgbc_peer_t *list, size_t max, size_t *count)
{
    *count = max < available ? max : available;
    for (size_t i = 0; i < *count; i++) {
        list[i] = (sgbc_peer_t){0};
        memset(list[i].fingerprint, (int)(0xab + i), 32);
    }
    return SGBC_OK;
}
int sgbc_send_public(const char *text, uint64_t *id)
{
    ++sent;
    *id = sent;
    size_t n = strlen(text);
    CHECK(n && n <= SGBC_PUBLIC_MAX);
    host.on_delivery(*id, SGBC_SENT);
    return SGBC_OK;
}
int sgbc_send_private(const uint8_t fp[32], const char *text, uint64_t *id)
{
    CHECK(fp[0] == 0xab && strlen(text) <= SGBC_PRIVATE_MAX);
    return sgbc_send_public(text, id);
}

static void test_storage(void)
{
    uint8_t data[65], copy[65];
    const char *key = "identity.v1";
    size_t n = sizeof copy;
    randombytes_buf(data, sizeof data);
    CHECK(host.load(key, copy, &n) == SGBC_NOT_FOUND);
    CHECK(host.store("other", data, sizeof data) != 0);
    CHECK(host.store(key, data, sizeof data - 1) != 0);
    rng_error = true;
    CHECK(host.store(key, data, sizeof data) != 0 && !vault.occupied);
    rng_error = false;
    CHECK(!host.store(key, data, sizeof data) && vault.occupied);
    CHECK(host.store(key, data, sizeof data) != 0);
    CHECK(!host.load(key, copy, &n) && !sodium_memcmp(data, copy, n));
    vault.box[0] ^= 1;
    CHECK(host.load(key, copy, &n) != 0);
    for (size_t i = 0; i < n; ++i) CHECK(!copy[i]);
    vault.box[0] ^= 1;
    sodium_memzero(copy, sizeof copy);
    sodium_memzero(data, sizeof data);
}

static void test_input(void)
{
    input_t in = {0};
    for (size_t i = 0; i < 128; i++) ingest(&in, 'x', 0);
    const char *start = "start 1800000000\n";
    for (const char *p = start; *p; ++p) ingest(&in, *p, 0);
    CHECK(!attempted && !in.used && !in.discard);
    ingest(&in, 0, 0);
    for (const char *p = start; *p; ++p) ingest(&in, *p, 0);
    CHECK(!attempted && !in.used && !in.discard);
    CHECK(command("start 4102444800") == SGBC_INVALID);
    CHECK(command("start 1750000000") == SGBC_INVALID);
    CHECK(command("start 99999999999999999999999") == SGBC_INVALID);
    CHECK(command("public 1") == SGBC_INACTIVE);
    CHECK(command("startms 1800000000") == SGBC_INVALID);
    CHECK(command("startms 180000000000x") == SGBC_INVALID);
    CHECK(command("startms 4102444800000") == SGBC_INVALID);
    CHECK(command("start 1800000000000") == SGBC_INVALID);
    CHECK(!command("startms 1800000000000") && attempted == 1);
    timer_us += 615000999;
    CHECK(utc_ms() == UINT64_C(1800000615000));
    CHECK(!command("clock") && !command("diag"));
    CHECK(!command("gatt"));
    CHECK(!command("profile"));
    timer_us = 2000000;
    CHECK(command("relay 1800000000") == SGBC_BUSY);
    CHECK(!command("pressure on") && !command("pressure off"));
    CHECK(!command("status"));
    CHECK(command("heap") == SGBC_BUSY);
    CHECK(!command("public 1024") && !command("public utf8"));
    CHECK(command("public 1025") == SGBC_INVALID && command("public 01") == SGBC_INVALID);
    CHECK(command("private 1") == SGBC_UNKNOWN_PEER);
    CHECK(command("private-one 255") == SGBC_UNKNOWN_PEER);
    available = 1;
    CHECK(!command("private-one 255"));
    available = 2;
    CHECK(command("private-one 123") == SGBC_UNKNOWN_PEER);
    CHECK(command("private 256") == SGBC_INVALID);
    char line[70] = "peer ";
    for (size_t i = 5; i < 69; i++) line[i] = i % 2 ? 'a' : 'B';
    alloc_error = true;
    CHECK(command(line) == SGBC_NO_MEMORY && !atomic_load(&grants[EXTERNAL]));
    alloc_error = false;
    CHECK(!command(line) && selected_valid && !atomic_load(&grants[EXTERNAL]));
    CHECK(!command("private 1") && !command("private utf8"));
    CHECK(sent == 5 && atomic_load(&delivered[SGBC_SENT]) == 5);
    line[68] = 'a';
    CHECK(!command(line) && !selected_valid && command("private 1") == SGBC_UNKNOWN_PEER);
    line[68] = 'Z';
    CHECK(command(line) == SGBC_INVALID && !selected_valid);
    line[68] = 'b';
    memcpy(line, "self ", 5);
    CHECK(!command(line));
    CHECK(command("expect public 4") == SGBC_UNKNOWN_PEER);
    memcpy(line, "peer ", 5);
    CHECK(!command(line) && selected_valid);
    sodium_memzero(line, sizeof line);
    CHECK(!command("expect private utf8"));
    CHECK(command("expect public 4") == SGBC_BUSY);
    sgbc_message_t m = {.text = multibyte, .text_len = sizeof multibyte - 1};
    memcpy(m.peer_fp, selected, 32);
    host.on_message(&m);
    CHECK(atomic_load(&expected) != 0);
    m.is_private = true;
    m.peer_fp[31] ^= 1;
    host.on_message(&m);
    CHECK(atomic_load(&expected) != 0 && !atomic_load(&matches));
    m.peer_fp[31] ^= 1;
    host.on_message(&m);
    CHECK(atomic_load(&matches) == 1 && !atomic_load(&expected));
    CHECK(!command("expect private 2"));
    host.on_message(&m);
    CHECK(atomic_load(&mismatches) == 1);
    CHECK(!command("public 4") && !command("expect public 4"));
    m = (sgbc_message_t){.text = "AAAA", .text_len = 4};
    memcpy(m.peer_fp, selected, 32);
    host.on_message(&m);
    CHECK(atomic_load(&matches) == 2);
    CHECK(atomic_load(&unexpected[0]) == 1 && atomic_load(&unexpected[1]) == 1);
    CHECK(atomic_load(&consumed_expectations) == 3);
    CHECK(pv_metrics[PV_fixture_wrong_peer] == 1 && pv_metrics[PV_fixture_other_kind] == 1);
    CHECK(pv_metrics[PV_fixture_nfc] == 2 && pv_metrics[PV_fixture_length] == 1);
    CHECK(command("expect public nfd") == SGBC_INVALID);
    CHECK(!command("expect private 4"));
    m.is_private = true;
    host.on_message(&m);
    CHECK(pv_metrics[PV_fixture_ascii] == 1 && matches == 3);
    CHECK(!command("expect private utf8"));
    m.text = "Gru\xcc\x88\xc3\x9f" "e";
    m.text_len = 8;
    host.on_message(&m);
    CHECK(!expected && mismatches == 2 && pv_metrics[PV_fixture_nfd] == 1);
    CHECK(!command("expect private nfd"));
    host.on_message(&m);
    CHECK(!expected && matches == 4 && pv_metrics[PV_fixture_nfd] == 2);
    CHECK(!command("expect private nfd"));
    m.text = "Gr\xc3\xbc\xc3\x9f" "e";
    m.text_len = 7;
    host.on_message(&m);
    CHECK(!expected && mismatches == 3 && pv_metrics[PV_fixture_length] == 3);
    CHECK(!command("expect private utf8"));
    host.on_message(&m);
    CHECK(!expected && matches == 5 && pv_metrics[PV_fixture_nfc] == 4);
    CHECK(!command("expect private utf8"));
    m.text = "1234567";
    host.on_message(&m);
    CHECK(!expected && mismatches == 4 && pv_metrics[PV_fixture_bytes] == 1);
    host.on_message(&m);
    CHECK(pv_metrics[PV_fixture_unarmed] == 1 && consumed_expectations == 9);
    CHECK(!command("pdiag"));
    char txt[NX_PUBLIC+1];
    for (unsigned k=0;k<2;++k) {
        m.is_private=!!k;
        m.text_len=k?NX_PRIVATE:NX_PUBLIC;
        m.text=txt;
        nx_fixture(txt,NULL,m.text_len);
        CHECK(!command(k?"expect private train":"expect public train"));
        host.on_message(&m);
        CHECK(!expected && matches==6+k);
        txt[m.text_len-1]^=1;
        CHECK(!command(k?"expect private train":"expect public train"));
        host.on_message(&m);
        CHECK(mismatches==5+k);
    }
    CHECK(!usb_fault(EAGAIN,1000));
    CHECK(usb_fault(EIO,21000) && usb.streak==1);
    CHECK(usb_fault(EIO,41000) && usb.bursts==1 && usb.longest==2);
    CHECK(!usb_fault(EWOULDBLOCK,61000) && usb.recovered_ms==40);
    CHECK(usb_fault(EINVAL,81000) && usb.bursts==2 && usb.eio==2);
    CHECK(!usb_fault(0,101000) && usb.poll_gap_ms==20);
    CHECK(!command("xdiag"));
}

int main(void)
{
    CHECK(sodium_init() >= 0);
    CHECK(reserve(30000, true) && !reserve(1, true) && !reserve(SIZE_MAX, false));
    unreserve(30000, true);
    test_input();
    test_storage();
    CHECK(!command("stop") && vault.occupied && !entropy());
    CHECK(!command("relay 1800000000") && attempted == 2);
    CHECK(!command("wipe") && !vault.occupied && !atomic_load(&claimed));
    CHECK(!atomic_load(&wiping) && !atomic_load(&pending) && atomic_load(&erased) == 1);
    CHECK(!atomic_load(&faults) && emitted);
    printf("demo: %u checks, %u starts, %u synthetic sends\n", checks, attempted, sent);
    return 0;
}

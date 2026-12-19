// SPDX-License-Identifier: AGPL-3.0-only
/* Exercise the pinned production API without deterministic key injection. */
#include "bc_crypto.h"
#include "bc_noise.h"
#include "bc_primitives.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;
#define CHECK(test) do { ++checks; if (!(test)) { \
    fprintf(stderr, "Noise check failed line=%d\n", __LINE__); exit(EXIT_FAILURE); \
} } while (0)
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

typedef struct {
    bc_noise_t a, b;
    uint8_t a_pk[32], b_pk[32];
} pair_t;

static bool zeroed(const void *p, size_t n)
{
    const uint8_t *bytes = p;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= bytes[i];
    return diff == 0;
}

static void clear_pair(pair_t *p)
{
    bc_noise_clear(&p->a);
    bc_noise_clear(&p->b);
    CHECK(zeroed(&p->a, sizeof p->a) && zeroed(&p->b, sizeof p->b));
    sodium_memzero(p, sizeof *p);
}

enum pin_mode { BOTH_CORRECT, WRONG_AT_A, WRONG_AT_B };

static void start_pair(pair_t *p, enum pin_mode mode)
{
    uint8_t a_sk[32], b_sk[32];
    CHECK(bc_random32(a_sk) && bc_random32(b_sk));
    CHECK(bc_x_public(a_sk, p->a_pk) && bc_x_public(b_sk, p->b_pk));
    /* Flip only the last byte, retaining the first 31 bytes of the key. */
    if (mode == WRONG_AT_A) p->b_pk[31] ^= 0x40;
    if (mode == WRONG_AT_B) p->a_pk[31] ^= 0x40;
    bool a_ok = bc_noise_init(&p->a, true, a_sk, p->b_pk);
    sodium_memzero(a_sk, sizeof a_sk);
    bool b_ok = bc_noise_init(&p->b, false, b_sk, p->a_pk);
    sodium_memzero(b_sk, sizeof b_sk);
    CHECK(a_ok && b_ok && p->a.phase == BC_XX_WRITE1 && p->b.phase == BC_XX_READ1);
    CHECK(!bc_noise_ready(&p->a) && !bc_noise_ready(&p->b));
}

static const size_t flight_len[] = {BC_XX_ONE, BC_XX_TWO, BC_XX_THREE};

static void flight(pair_t *p, unsigned i)
{
    bc_noise_t *tx = i == 1 ? &p->b : &p->a;
    bc_noise_t *rx = i == 1 ? &p->a : &p->b;
    uint8_t frame[BC_XX_TWO];
    size_t n = SIZE_MAX, m = SIZE_MAX;
    CHECK(bc_noise_write(tx, NULL, 0, frame, flight_len[i], &n));
    CHECK(n == flight_len[i] && bc_noise_ready(tx) == (i == 2));
    CHECK(bc_noise_read(rx, frame, n, NULL, 0, &m));
    CHECK(m == 0 && bc_noise_ready(rx) == (i == 2));
    sodium_memzero(frame, sizeof frame);
}

static void establish(pair_t *p)
{
    start_pair(p, BOTH_CORRECT);
    for (unsigned i = 0; i < COUNT(flight_len); ++i) flight(p, i);
    CHECK(bc_noise_ready(&p->a) && bc_noise_ready(&p->b));
    CHECK(!sodium_memcmp(p->a.hash, p->b.hash, 32) && !zeroed(p->a.hash, 32));
    CHECK(!sodium_memcmp(p->a.remote, p->b_pk, 32));
    CHECK(!sodium_memcmp(p->b.remote, p->a_pk, 32));
    CHECK(!sodium_memcmp(p->a.state.transport.send, p->b.state.transport.receive, 32));
    CHECK(!sodium_memcmp(p->a.state.transport.receive, p->b.state.transport.send, 32));
    CHECK(sodium_memcmp(p->a.state.transport.send, p->a.state.transport.receive, 32) != 0);
}

static void bad_inputs(void)
{
    bc_noise_t s = {0};
    uint8_t material[32], pin[32], zero[32] = {0}, out[BC_XX_TWO];
    size_t n = SIZE_MAX;
    CHECK(bc_random32(material) && bc_random32(pin));
    CHECK(!bc_noise_init(NULL, false, material, pin));
    CHECK(!bc_noise_init(&s, true, NULL, pin) && zeroed(&s, sizeof s));
    CHECK(!bc_noise_init(&s, true, zero, pin) && zeroed(&s, sizeof s));
    CHECK(!bc_noise_init(&s, false, material, zero) && zeroed(&s, sizeof s));
    CHECK(bc_noise_init(&s, true, material, pin));
    CHECK(!bc_noise_init(&s, true, material, NULL) && zeroed(&s, sizeof s));
    CHECK(!bc_noise_ready(NULL) && !bc_noise_ready(&s));
    CHECK(!bc_noise_open(&s, out, sizeof out, zero, sizeof zero, &n) && !n);
    CHECK(!bc_noise_seal(&s, NULL, 0, out, sizeof out, &n) && !n);
    CHECK(!bc_noise_read(&s, out, sizeof out, NULL, 0, &n) && !n);
    CHECK(!bc_noise_write(&s, NULL, 0, out, sizeof out, &n) && !n);
    CHECK(bc_noise_init(&s, false, material, pin));
    CHECK(!bc_noise_read(&s, zero, sizeof zero, NULL, 0, &n) && !n);
    CHECK(zeroed(&s, sizeof s));
    /* A low-order ephemeral must fail at import or by the first DH. */
    zero[0] = 1;
    CHECK(bc_noise_init(&s, false, material, pin));
    bool imported = bc_noise_read(&s, zero, sizeof zero, NULL, 0, &n);
    CHECK(!imported || !bc_noise_write(&s, NULL, 0, out, sizeof out, &n));
    CHECK(!n && zeroed(&s, sizeof s));
    sodium_memzero(material, sizeof material);
    sodium_memzero(pin, sizeof pin);
    sodium_memzero(out, sizeof out);
    bc_noise_clear(NULL);
}

static void wrong_pins(void)
{
    pair_t p = {0};
    uint8_t frame[BC_XX_TWO];
    size_t n, m = SIZE_MAX;
    start_pair(&p, WRONG_AT_A);
    flight(&p, 0);
    CHECK(bc_noise_write(&p.b, NULL, 0, frame, sizeof frame, &n));
    CHECK(!bc_noise_read(&p.a, frame, n, NULL, 0, &m));
    CHECK(!m && zeroed(&p.a, sizeof p.a));
    CHECK(!bc_noise_write(&p.a, NULL, 0, frame, sizeof frame, &m) && !m);
    clear_pair(&p);
    start_pair(&p, WRONG_AT_B);
    flight(&p, 0);
    flight(&p, 1);
    CHECK(bc_noise_write(&p.a, NULL, 0, frame, sizeof frame, &n));
    CHECK(!bc_noise_read(&p.b, frame, n, NULL, 0, &m));
    CHECK(!m && zeroed(&p.b, sizeof p.b));
    CHECK(!bc_noise_seal(&p.b, NULL, 0, frame, sizeof frame, &m) && !m);
    sodium_memzero(frame, sizeof frame);
    clear_pair(&p);
}

static void malformed_flights(void)
{
    pair_t p = {0};
    for (unsigned stage = 0; stage < 3; ++stage) {
        for (unsigned fault = 0; fault < 9; ++fault) {
            start_pair(&p, BOTH_CORRECT);
            for (unsigned i = 0; i < stage; ++i) flight(&p, i);
            bc_noise_t *tx = stage == 1 ? &p.b : &p.a;
            bc_noise_t *rx = stage == 1 ? &p.a : &p.b;
            uint8_t frame[BC_XX_TWO + 1] = {0}, payload[2] = {1, 0};
            size_t n = SIZE_MAX, m = SIZE_MAX;
            if (fault < 3) {
                size_t len = fault == 0 ? 0 : fault == 1 ? 1 : SIZE_MAX;
                size_t cap = fault == 0 ? flight_len[stage] - 1 : sizeof frame;
                CHECK(!bc_noise_write(tx, payload, len, frame, cap, &n));
                CHECK(!n && zeroed(tx, sizeof *tx));
            } else {
                CHECK(bc_noise_write(tx, NULL, 0, frame, sizeof frame, &n));
                const uint8_t *input = frame;
                switch (fault) {
                case 3: --n; break;
                case 4: ++n; break;
                case 5: n = SIZE_MAX; break;
                case 6: n = 0; break;
                case 7:
                    if (stage == 0) memset(frame, 0, n);
                    else frame[n - 1] ^= 1;
                    break;
                case 8:
                    if (stage == 0) input = NULL;
                    else frame[stage == 1 ? 32 : 0] ^= 1;
                    break;
                }
                /* Give the receiver room for an extra byte. Production XX
                 * still rejects any application bytes in the handshake. */
                CHECK(!bc_noise_read(rx, input, n, payload, sizeof payload, &m));
                CHECK(!m && zeroed(rx, sizeof *rx));
            }
            sodium_memzero(frame, sizeof frame);
            clear_pair(&p);
        }
    }
}

static uint32_t counter(const uint8_t *frame)
{
    return ((uint32_t)frame[0] << 24) | ((uint32_t)frame[1] << 16) |
           ((uint32_t)frame[2] << 8) | frame[3];
}

static void transport_bounds(void)
{
    pair_t p = {0};
    establish(&p);
    uint8_t *plain = malloc(BC_NOISE_PLAIN_MAX);
    uint8_t *out = malloc(BC_NOISE_PLAIN_MAX);
    uint8_t *sealed = malloc(BC_NOISE_CIPHER_MAX);
    CHECK(plain && out && sealed);
    memset(plain, 0x61, BC_NOISE_PLAIN_MAX);
    size_t n = SIZE_MAX, m = SIZE_MAX;
    CHECK(!bc_noise_seal(&p.a, NULL, 1, sealed, BC_NOISE_CIPHER_MAX, &n) && !n);
    CHECK(!bc_noise_seal(&p.a, plain, SIZE_MAX, sealed, BC_NOISE_CIPHER_MAX, &n) && !n);
    CHECK(!bc_noise_seal(&p.a, plain, BC_NOISE_PLAIN_MAX + 1, sealed, BC_NOISE_CIPHER_MAX, &n) && !n);
    CHECK(!bc_noise_seal(&p.a, plain, BC_NOISE_PLAIN_MAX, sealed, BC_NOISE_CIPHER_MAX - 1, &n) && !n);
    CHECK(!bc_noise_seal(&p.a, plain, 1, NULL, BC_NOISE_CIPHER_MAX, &n) && !n);
    CHECK(!bc_noise_seal(&p.a, plain, 1, sealed, BC_NOISE_CIPHER_MAX, NULL));
    CHECK(bc_noise_seal(&p.a, plain, BC_NOISE_PLAIN_MAX, sealed, BC_NOISE_CIPHER_MAX, &n));
    CHECK(n == BC_NOISE_CIPHER_MAX && !counter(sealed));
    for (size_t i = 0; i < BC_NOISE_OVERHEAD; ++i)
        CHECK(!bc_noise_open(&p.b, sealed, i, out, BC_NOISE_PLAIN_MAX, &m) && !m);
    CHECK(!bc_noise_open(&p.b, NULL, n, out, BC_NOISE_PLAIN_MAX, &m) && !m);
    CHECK(!bc_noise_open(&p.b, sealed, n, out, BC_NOISE_PLAIN_MAX, NULL));
    CHECK(!bc_noise_open(&p.b, sealed, n + 1, out, BC_NOISE_PLAIN_MAX, &m) && !m);
    CHECK(!bc_noise_open(&p.b, sealed, SIZE_MAX, out, BC_NOISE_PLAIN_MAX, &m) && !m);
    CHECK(!bc_noise_open(&p.b, sealed, n, NULL, BC_NOISE_PLAIN_MAX, &m) && !m);
    CHECK(!bc_noise_open(&p.b, sealed, n, out, BC_NOISE_PLAIN_MAX - 1, &m) && !m);
    memset(out, 1, BC_NOISE_PLAIN_MAX);
    sealed[n - 1] ^= 1;
    CHECK(!bc_noise_open(&p.b, sealed, n, out, BC_NOISE_PLAIN_MAX, &m) && !m);
    CHECK(zeroed(out, BC_NOISE_PLAIN_MAX));
    sealed[n - 1] ^= 1;
    CHECK(bc_noise_open(&p.b, sealed, n, out, BC_NOISE_PLAIN_MAX, &m));
    CHECK(m == BC_NOISE_PLAIN_MAX && !sodium_memcmp(plain, out, m));
    CHECK(!bc_noise_open(&p.b, sealed, n, out, BC_NOISE_PLAIN_MAX, &m) && !m);
    /* Reverse direction starts at nonce zero with an independent key. */
    CHECK(bc_noise_seal(&p.b, NULL, 0, sealed, BC_NOISE_OVERHEAD, &n));
    CHECK(n == BC_NOISE_OVERHEAD && !counter(sealed));
    CHECK(bc_noise_open(&p.a, sealed, n, out, 0, &m) && !m);
    CHECK(!bc_noise_open(&p.a, sealed, n, out, 0, &m) && !m);
    sodium_memzero(out, BC_NOISE_PLAIN_MAX);
    sodium_memzero(plain, BC_NOISE_PLAIN_MAX);
    sodium_memzero(sealed, BC_NOISE_CIPHER_MAX);
    free(out);
    free(plain);
    free(sealed);
    clear_pair(&p);
}

static void replay_boundaries(void)
{
    pair_t p = {0};
    establish(&p);
    enum { LAST = 1030, FRAME = BC_NOISE_OVERHEAD + 1 };
    const unsigned ages[] = {1, 7, 8, 63, 64, 1023, 1024, 1025};
    uint8_t retained[COUNT(ages)][FRAME], frame[FRAME], plain = 0x61, out = 0;
    size_t n, m;
    for (unsigned i = 0; i <= LAST; ++i) {
        CHECK(bc_noise_seal(&p.a, &plain, 1, frame, sizeof frame, &n));
        CHECK(n == sizeof frame && counter(frame) == i);
        for (size_t j = 0; j < COUNT(ages); ++j)
            if (i == LAST - ages[j]) memcpy(retained[j], frame, n);
        if (i == 256) {
            /* Independent provider open verifies byte order at the first
             * two-byte counter, including the 12-byte ChaChaPoly nonce. */
            const uint8_t nonce[12] = {0, 0, 0, 0, 0, 1};
            CHECK(bc_aead_open(p.b.state.transport.receive, nonce, NULL, 0, frame + 4,
                               n - 4, &out, 1, &m) && m == 1 && out == plain);
            CHECK(bc_noise_open(&p.b, frame, n, &out, 1, &m) && m == 1 && out == plain);
        }
    }
    uint8_t bad[FRAME];
    memcpy(bad, frame, n);
    memset(bad, 0xff, 4);
    CHECK(!bc_noise_open(&p.b, bad, n, &out, 1, &m) && !m);
    bad[3] = 0xfe;
    CHECK(!bc_noise_open(&p.b, bad, n, &out, 1, &m) && !m);
    CHECK(p.b.state.transport.highest == 256);
    CHECK(bc_noise_open(&p.b, frame, n, &out, 1, &m) && m == 1 && out == plain);
    CHECK(p.b.state.transport.highest == LAST);
    for (size_t j = 0; j < COUNT(ages); ++j) {
        bool ok = bc_noise_open(&p.b, retained[j], n, &out, 1, &m);
        CHECK(ok == (ages[j] < BC_NOISE_WINDOW));
        CHECK(ok ? m == 1 && out == plain : m == 0);
        CHECK(!bc_noise_open(&p.b, retained[j], n, &out, 1, &m) && !m);
        CHECK(p.b.state.transport.highest == LAST);
    }
    /* Counter 1031 shares its ring slot with previously accepted counter 7. */
    CHECK(bc_noise_seal(&p.a, &plain, 1, frame, sizeof frame, &n));
    CHECK(counter(frame) == LAST + 1);
    CHECK(bc_noise_open(&p.b, frame, n, &out, 1, &m));
    CHECK(!bc_noise_open(&p.b, retained[5], n, &out, 1, &m) && !m);
    /* Skip forward to the last legal counter without duplicating live keys. */
    p.a.state.transport.next = UINT32_MAX - 1u;
    CHECK(bc_noise_seal(&p.a, &plain, 1, frame, sizeof frame, &n));
    CHECK(counter(frame) == UINT32_MAX - 1u && p.a.state.transport.next == UINT32_MAX);
    CHECK(bc_noise_open(&p.b, frame, n, &out, 1, &m) && m == 1 && out == plain);
    CHECK(!bc_noise_open(&p.b, frame, n, &out, 1, &m) && !m);
    CHECK(!bc_noise_seal(&p.a, &plain, 1, frame, sizeof frame, &n) && !n);
    CHECK(!bc_noise_seal(&p.a, &plain, 1, frame, sizeof frame, &n) && !n);
    CHECK(p.a.state.transport.next == UINT32_MAX);
    sodium_memzero(retained, sizeof retained);
    sodium_memzero(bad, sizeof bad);
    sodium_memzero(frame, sizeof frame);
    clear_pair(&p);
}

static void restart(void)
{
    pair_t p = {0};
    establish(&p);
    uint8_t prior[BC_NOISE_OVERHEAD + 1], current[sizeof prior], data = 1, out = 0;
    size_t n, m;
    CHECK(bc_noise_seal(&p.a, &data, 1, prior, sizeof prior, &n));
    CHECK(!bc_noise_open(&p.a, prior, n, &out, 1, &m) && !m);
    CHECK(!bc_noise_read(&p.b, prior, n, NULL, 0, &m) && !m);
    CHECK(bc_noise_ready(&p.b));
    clear_pair(&p);
    CHECK(!bc_noise_open(&p.b, prior, n, &out, 1, &m) && !m);
    establish(&p);
    CHECK(!bc_noise_open(&p.b, prior, n, &out, 1, &m) && !m);
    CHECK(bc_noise_seal(&p.a, &data, 1, current, sizeof current, &n));
    CHECK(!counter(current) && sodium_memcmp(current, prior, n) != 0);
    CHECK(bc_noise_open(&p.b, current, n, &out, 1, &m) && m == 1 && out == data);
    sodium_memzero(prior, sizeof prior);
    sodium_memzero(current, sizeof current);
    clear_pair(&p);
}

int main(void)
{
    CHECK(sodium_init() >= 0);
    bad_inputs();
    wrong_pins();
    malformed_flights();
    transport_bounds();
    replay_boundaries();
    restart();
    printf("noise production checks=%lu state_bytes=%zu window=%u\n",
           checks, sizeof(bc_noise_t), (unsigned)BC_NOISE_WINDOW);
    return 0;
}

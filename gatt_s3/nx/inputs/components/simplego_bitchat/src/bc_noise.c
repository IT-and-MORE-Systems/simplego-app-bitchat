// SPDX-License-Identifier: AGPL-3.0-only
/* Noise XX state machine, using provider primitives exclusively.
 * Transcript and KDF operations follow the Noise specification, sections 4-5. */
#include "bc_noise.h"
#include "bc_diag.h"
#include "bc_primitives.h"
#include "bc_crypto.h"
#include <string.h>

enum { TEST_FIELD = 128, HASH_INPUT = 32 + TEST_FIELD + BC_AEAD_TAG };
static const uint8_t zero32[32];
static const uint8_t protocol[] = "Noise_XX_25519_ChaChaPoly_SHA256";
_Static_assert(sizeof protocol - 1 == 32, "Noise protocol name");
_Static_assert(BC_NOISE_CIPHER_MAX <= BC_PRIMITIVE_MAX, "AEAD capacity");

static bool nonzero(const uint8_t key[32])
{
    return key && sodium_memcmp(key, zero32, 32) != 0;
}

void bc_noise_clear(bc_noise_t *s)
{
    if (s) sodium_memzero(s, sizeof *s);
}

bool bc_noise_ready(const bc_noise_t *s)
{
    return s && s->phase == BC_XX_ESTABLISHED;
}

/* The fixed protocol name fits the initial 32-byte hash exactly. The empty
 * prologue and each empty payload still require a MixHash operation. */
static bool mix_hash(bc_noise_t *s, const uint8_t *bytes, size_t n)
{
    uint8_t input[HASH_INPUT];
    if (n > sizeof input - 32 || (n && !bytes)) return false;
    memcpy(input, s->hash, 32);
    if (n) memcpy(input + 32, bytes, n);
    bool ok = bc_sha256(input, 32 + n, s->hash);
    sodium_memzero(input, sizeof input);
    return ok;
}

/* Noise HKDF with exactly two 32-byte outputs and empty info.
 * Every PRF invocation is provided by PSA or libsodium. */
static bool two_outputs(const uint8_t ck[32], const uint8_t *ikm, size_t n,
                        uint8_t first[32], uint8_t second[32])
{
    uint8_t temp[32], input[33] = {1};
    bool ok = bc_hmac256(ck, ikm, n, temp) && bc_hmac256(temp, input, 1, first);
    if (ok) {
        memcpy(input, first, 32);
        input[32] = 2;
        ok = bc_hmac256(temp, input, 33, second);
    }
    sodium_memzero(input, sizeof input);
    sodium_memzero(temp, sizeof temp);
    return ok;
}

static bool dh(bc_handshake_t *h, const uint8_t sk[32], const uint8_t peer[32])
{
    uint8_t shared[32], next[32];
    bool ok = bc_x_shared(sk, peer, shared) && nonzero(shared) &&
              two_outputs(h->chaining, shared, 32, next, h->key);
    if (ok) {
        memcpy(h->chaining, next, 32);
        h->nonce = 0;
        h->keyed = true;
    }
    sodium_memzero(shared, sizeof shared);
    sodium_memzero(next, sizeof next);
    return ok;
}

/* ChaChaPoly nonce = 4 zero bytes followed by LE64. Mobile counters occupy
 * only the low 32 bits. The separate on-wire transport prefix is BE32. */
static void nonce_for(uint32_t value, uint8_t nonce[12])
{
    memset(nonce, 0, 12);
    for (unsigned i = 0; i < 4; ++i) nonce[4 + i] = (uint8_t)(value >> (8u * i));
}

static bool crypt_field(bc_noise_t *s, bool writing, const uint8_t *src, size_t len,
                        uint8_t *out, size_t cap, size_t *written)
{
    bc_handshake_t *h = &s->state.hs;
    if (!h->keyed) {
        if (len > cap || (len && (!out || !src))) return false;
        if (len) memcpy(out, src, len);
        *written = len;
        return mix_hash(s, src, len);
    }
    uint8_t nonce[12];
    nonce_for(h->nonce, nonce);
    bool ok = writing
        ? bc_aead_seal(h->key, nonce, s->hash, 32, src, len, out, cap, written)
        : bc_aead_open(h->key, nonce, s->hash, 32, src, len, out, cap, written);
    if (!ok) return false;
    ++h->nonce;
    return writing ? mix_hash(s, out, *written) : mix_hash(s, src, len);
}

static bool split(bc_noise_t *s)
{
    uint8_t first[32], second[32];
    bool ok = two_outputs(s->state.hs.chaining, NULL, 0, first, second);
    sodium_memzero(&s->state, sizeof s->state);
    if (ok) {
        memcpy(s->state.transport.send, s->initiator ? first : second, 32);
        memcpy(s->state.transport.receive, s->initiator ? second : first, 32);
        s->phase = BC_XX_ESTABLISHED;
    }
    sodium_memzero(first, sizeof first);
    sodium_memzero(second, sizeof second);
    return ok;
}

static bool initialize(bc_noise_t *s, bool initiator, const uint8_t sk[32],
                       const uint8_t *expected, const uint8_t *fixed,
                       const uint8_t *prologue, size_t len)
{
    if (!s) return false;
    bc_noise_clear(s);
    if (!nonzero(sk) || (expected && !nonzero(expected)) || len > TEST_FIELD ||
        (len && !prologue)) return false;
    bc_handshake_t *h = &s->state.hs;
    if (fixed) memcpy(h->ephemeral, fixed, 32);
    else if (!bc_random32(h->ephemeral)) goto failed;
    if (!nonzero(h->ephemeral) || sodium_memcmp(sk, h->ephemeral, 32) == 0) goto failed;
    memcpy(h->local, sk, 32);
    if (expected) {
        memcpy(h->expected, expected, 32);
        h->pinned = true;
    }
    memcpy(s->hash, protocol, 32);
    memcpy(h->chaining, protocol, 32);
    if (!mix_hash(s, prologue, len)) goto failed;
    s->initiator = initiator;
    s->phase = initiator ? BC_XX_WRITE1 : BC_XX_READ1;
    return true;
failed:
    bc_noise_clear(s);
    return false;
}

bool bc_noise_init(bc_noise_t *s, bool initiator, const uint8_t sk[32],
                   const uint8_t expected[32])
{
    if (!expected) {
        bc_noise_clear(s);
        return false;
    }
    return initialize(s, initiator, sk, expected, NULL, NULL, 0);
}

#if defined(BC_NOISE_TEST) && !defined(ESP_PLATFORM)
bool bc_noise_init_test(bc_noise_t *s, bool initiator, const uint8_t sk[32],
                        const uint8_t eph[32], const uint8_t *prologue, size_t len)
{
    if (!eph) {
        bc_noise_clear(s);
        return false;
    }
    return initialize(s, initiator, sk, NULL, eph, prologue, len);
}
#endif

static size_t payload_limit(const bc_noise_t *s)
{
#if defined(BC_NOISE_TEST) && !defined(ESP_PLATFORM)
    if (!s->state.hs.pinned) return TEST_FIELD;
#else
    (void)s;
#endif
    return 0;
}

static bool write_static(bc_noise_t *s, uint8_t *out)
{
    uint8_t local_pk[32];
    size_t n = 0;
    bool ok = bc_x_public(s->state.hs.local, local_pk) &&
              crypt_field(s, true, local_pk, 32, out, 48, &n) && n == 48;
    sodium_memzero(local_pk, sizeof local_pk);
    return ok;
}

static bool read_static(bc_noise_t *s, const uint8_t *in)
{
    size_t n = 0;
    bc_handshake_t *h = &s->state.hs;
    return crypt_field(s, false, in, 48, s->remote, 32, &n) && n == 32 &&
           (!h->pinned || sodium_memcmp(s->remote, h->expected, 32) == 0);
}

bool bc_noise_write(bc_noise_t *s, const uint8_t *payload, size_t len,
                    uint8_t *out, size_t cap, size_t *written)
{
    if (written) *written = 0;
    if (!s || (s->phase != BC_XX_WRITE1 && s->phase != BC_XX_WRITE2 &&
               s->phase != BC_XX_WRITE3)) return false;
    bc_handshake_t *h = &s->state.hs;
    const bool first = s->phase == BC_XX_WRITE1;
    const bool second = s->phase == BC_XX_WRITE2;
    const size_t base = first ? BC_XX_ONE : second ? BC_XX_TWO : BC_XX_THREE;
    if (!written || !out || (len && !payload) || len > payload_limit(s) || cap < base + len)
        goto failed;
    size_t pos = 0, n = 0;
    if (first || second) {
        if (!bc_x_public(h->ephemeral, out) || !mix_hash(s, out, 32)) goto erase;
        pos = 32;
    }
    if (!first) {
        /* Responder flight 2 carries ee, s, es. Initiator flight 3 carries s, se.
         * In both sending roles the second DH uses our static and the peer's e. */
        if (second && !dh(h, h->ephemeral, h->remote_e)) goto erase;
        if (!write_static(s, out + pos) || !dh(h, h->local, h->remote_e)) goto erase;
        pos += 48;
    }
    if (!crypt_field(s, true, payload, len, out + pos, cap - pos, &n) ||
        pos + n != base + len) goto erase;
    if (first) s->phase = BC_XX_READ2;
    else if (second) s->phase = BC_XX_READ3;
    else if (!split(s)) goto erase;
    *written = base + len;
    return true;
erase:
    sodium_memzero(out, base + len);
failed:
    bc_noise_clear(s);
    return false;
}

bool bc_noise_read(bc_noise_t *s, const uint8_t *frame, size_t len,
                   uint8_t *out, size_t cap, size_t *written)
{
    if (written) *written = 0;
    if (!s || (s->phase != BC_XX_READ1 && s->phase != BC_XX_READ2 &&
               s->phase != BC_XX_READ3)) return false;
    bc_handshake_t *h = &s->state.hs;
    const bool first = s->phase == BC_XX_READ1;
    const bool second = s->phase == BC_XX_READ2;
    const size_t base = first ? BC_XX_ONE : second ? BC_XX_TWO : BC_XX_THREE;
    if (!written || !frame || len < base || len - base > payload_limit(s) ||
        len - base > cap || (!out && len != base)) goto failed;
    size_t pos = 0, n = 0;
    uint8_t empty = 0;
    if (first || second) {
        if (!nonzero(frame) || !mix_hash(s, frame, 32)) goto failed;
        memcpy(h->remote_e, frame, 32);
        pos = 32;
    }
    if (!first) {
        if (second && !dh(h, h->ephemeral, h->remote_e)) goto failed;
        if (!read_static(s, frame + pos) || !dh(h, h->ephemeral, s->remote)) goto failed;
        pos += 48;
    }
    if (!crypt_field(s, false, frame + pos, len - pos, out ? out : &empty,
                     out ? cap : 0, &n) || n != len - base) goto erase;
    if (first) s->phase = BC_XX_WRITE2;
    else if (second) s->phase = BC_XX_WRITE3;
    else if (!split(s)) goto erase;
    *written = n;
    return true;
erase:
    if (out && len > base) sodium_memzero(out, len - base);
failed:
    bc_noise_clear(s);
    return false;
}

static bool fresh(const bc_transport_t *t, uint32_t counter)
{
    if (counter == UINT32_MAX) return false;
    if (counter > t->highest) return true;
    if (t->highest - counter >= BC_NOISE_WINDOW) return false;
    uint32_t slot = counter % BC_NOISE_WINDOW;
    return !(t->seen[slot / 64] & (UINT64_C(1) << (slot % 64)));
}

/* The circular window advances only after successful authentication. The
 * number of cleared bits per packet is at most BC_NOISE_WINDOW - 1. */
static void record(bc_transport_t *t, uint32_t counter)
{
    if (counter > t->highest) {
        uint32_t skip = counter - t->highest;
        if (skip >= BC_NOISE_WINDOW) memset(t->seen, 0, sizeof t->seen);
        else for (uint32_t i = 1; i <= skip; ++i) {
            uint32_t slot = (t->highest + i) % BC_NOISE_WINDOW;
            t->seen[slot / 64] &= ~(UINT64_C(1) << (slot % 64));
        }
        t->highest = counter;
    }
    uint32_t slot = counter % BC_NOISE_WINDOW;
    t->seen[slot / 64] |= UINT64_C(1) << (slot % 64);
}

bool bc_noise_seal(bc_noise_t *s, const uint8_t *in, size_t len,
                   uint8_t *out, size_t cap, size_t *written)
{
    if (written) *written = 0;
    if (!written || !bc_noise_ready(s) || (len && !in) || !out ||
        len > BC_NOISE_PLAIN_MAX || cap < len + BC_NOISE_OVERHEAD) return false;
    bc_transport_t *t = &s->state.transport;
    uint32_t c = t->next;
    if (c == UINT32_MAX) return false;
    uint8_t nonce[12];
    nonce_for(c, nonce);
    size_t n = 0;
    if (!bc_aead_seal(t->send, nonce, NULL, 0, in, len, out + 4, cap - 4, &n) ||
        n != len + BC_AEAD_TAG) {
        sodium_memzero(out, len + BC_NOISE_OVERHEAD);
        bc_noise_clear(s);
        return false;
    }
    for (unsigned i = 0; i < 4; ++i) out[i] = (uint8_t)(c >> (24u - 8u * i));
    ++t->next;
    *written = n + 4;
    return true;
}

bool bc_noise_open(bc_noise_t *s, const uint8_t *in, size_t len,
                   uint8_t *out, size_t cap, size_t *written)
{
    if (written) *written = 0;
    if (!written || !bc_noise_ready(s) || !in || !out || len < BC_NOISE_OVERHEAD ||
        len > BC_NOISE_CIPHER_MAX || cap < len - BC_NOISE_OVERHEAD) {
        pv_hit(PV_noise_invalid);
        return false;
    }
    bc_transport_t *t = &s->state.transport;
    uint32_t c = 0;
    for (unsigned i = 0; i < 4; ++i) c = (c << 8) | in[i];
    if (!fresh(t, c)) {
        pv_hit(c == UINT32_MAX ? PV_nonce_invalid : PV_replay);
        return false;
    }
    uint8_t nonce[12];
    nonce_for(c, nonce);
    size_t n = 0;
    if (!bc_aead_open(t->receive, nonce, NULL, 0, in + 4, len - 4, out, cap, &n) ||
        n != len - BC_NOISE_OVERHEAD) {
        pv_hit(PV_noise_auth);
        if (len > BC_NOISE_OVERHEAD) sodium_memzero(out, len - BC_NOISE_OVERHEAD);
        return false;
    }
    record(t, c);
    *written = n;
    return true;
}

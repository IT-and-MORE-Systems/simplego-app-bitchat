// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_primitives.h"
#include "bc_crypto.h"

#if defined(ESP_PLATFORM)
#include <psa/crypto.h>
#elif defined(BC_HOST_SODIUM_ABI)
/* Only the Linux runtime-only test profile lacks development headers. */
void randombytes_buf(void *, size_t);
int crypto_auth_hmacsha256(unsigned char *, const unsigned char *, unsigned long long,
                           const unsigned char *);
int crypto_scalarmult_curve25519_base(unsigned char *, const unsigned char *);
int crypto_scalarmult_curve25519(unsigned char *, const unsigned char *, const unsigned char *);
int crypto_aead_chacha20poly1305_ietf_encrypt(
    unsigned char *, unsigned long long *, const unsigned char *, unsigned long long,
    const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *,
    const unsigned char *);
int crypto_aead_chacha20poly1305_ietf_decrypt(
    unsigned char *, unsigned long long *, unsigned char *, const unsigned char *,
    unsigned long long, const unsigned char *, unsigned long long, const unsigned char *,
    const unsigned char *);
#endif

/* PSA and libsodium receive a valid pointer even for a zero-byte message. */
static const uint8_t empty;

static bool overlap(const void *out, size_t n, const void *in, size_t m)
{
    if (!n || !m || !in) return false;
    uintptr_t x = (uintptr_t)out, y = (uintptr_t)in;
    return x <= y ? y - x < n : x - y < m;
}

static bool check32(uint8_t out[32], bool ok)
{
    if (!ok) sodium_memzero(out, 32);
    return ok;
}

bool bc_sha256(const uint8_t *in, size_t len, uint8_t out[32])
{
    if (!out || overlap(out, 32, in, len)) return false;
    if (len > BC_PRIMITIVE_MAX || (!in && len)) return check32(out, false);
#ifdef ESP_PLATFORM
    size_t written = 0;
    psa_status_t rc = psa_hash_compute(PSA_ALG_SHA_256, in ? in : &empty, len,
                                       out, 32, &written);
    return check32(out, rc == PSA_SUCCESS && written == 32);
#else
    return check32(out, crypto_hash_sha256(out, in ? in : &empty, len) == 0);
#endif
}

bool bc_hmac256(const uint8_t key[32], const uint8_t *in, size_t len, uint8_t out[32])
{
    if (!out || overlap(out, 32, key, 32) || overlap(out, 32, in, len)) return false;
    if (!key || len > BC_PRIMITIVE_MAX || (!in && len)) return check32(out, false);
#ifdef ESP_PLATFORM
    const psa_algorithm_t algorithm = PSA_ALG_HMAC(PSA_ALG_SHA_256);
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, algorithm);
    psa_status_t rc = psa_import_key(&attr, key, 32, &id);
    psa_reset_key_attributes(&attr);
    if (rc != PSA_SUCCESS) return check32(out, false);

    size_t written = 0;
    rc = psa_mac_compute(id, algorithm, in ? in : &empty, len, out, 32, &written);
    psa_status_t destroyed = psa_destroy_key(id);
    return check32(out, rc == PSA_SUCCESS && written == 32 && destroyed == PSA_SUCCESS);
#else
    return check32(out, crypto_auth_hmacsha256(out, in ? in : &empty, len, key) == 0);
#endif
}

bool bc_random32(uint8_t out[32])
{
    if (!out) return false;
#ifdef ESP_PLATFORM
    return check32(out, psa_generate_random(out, 32) == PSA_SUCCESS);
#else
    randombytes_buf(out, 32);
    return true;
#endif
}

bool bc_x_public(const uint8_t sk[32], uint8_t pk[32])
{
    if (!pk || overlap(pk, 32, sk, 32)) return false;
    return check32(pk, sk && crypto_scalarmult_curve25519_base(pk, sk) == 0);
}

bool bc_x_shared(const uint8_t sk[32], const uint8_t pk[32], uint8_t shared[32])
{
    if (!shared || overlap(shared, 32, sk, 32) || overlap(shared, 32, pk, 32)) return false;
    /* libsodium rejects low-order points and all-zero products. */
    return check32(shared, sk && pk && crypto_scalarmult_curve25519(shared, sk, pk) == 0);
}

static bool aead(bool seal, const uint8_t key[32], const uint8_t nonce[12],
                 const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t len,
                 uint8_t *out, size_t cap, size_t *written)
{
    if (!written) return false;
    *written = 0;
    if (!key || !nonce || !out || (!in && len) || (!ad && ad_len) ||
        ad_len > BC_PRIMITIVE_MAX || len > BC_PRIMITIVE_MAX ||
        (seal ? len > BC_PRIMITIVE_MAX - BC_AEAD_TAG : len < BC_AEAD_TAG)) return false;
    size_t need = seal ? len + BC_AEAD_TAG : len - BC_AEAD_TAG;
    if (cap < need || overlap(out, need, in, len) || overlap(out, need, ad, ad_len) ||
        overlap(out, need, key, 32) || overlap(out, need, nonce, 12)) return false;

    unsigned long long produced = 0;
    int rc;
    if (seal) {
        rc = crypto_aead_chacha20poly1305_ietf_encrypt(out, &produced, in ? in : &empty,
                                                       len, ad, ad_len, NULL, nonce, key);
    } else {
        rc = crypto_aead_chacha20poly1305_ietf_decrypt(out, &produced, NULL,
                                                       in, len, ad, ad_len, nonce, key);
    }
    if (rc != 0 || produced != need) {
        if (need) sodium_memzero(out, need);
        return false;
    }
    *written = need;
    return true;
}

bool bc_aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t len,
                  uint8_t *out, size_t cap, size_t *written)
{
    return aead(true, key, nonce, ad, ad_len, in, len, out, cap, written);
}

bool bc_aead_open(const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t len,
                  uint8_t *out, size_t cap, size_t *written)
{
    return aead(false, key, nonce, ad, ad_len, in, len, out, cap, written);
}

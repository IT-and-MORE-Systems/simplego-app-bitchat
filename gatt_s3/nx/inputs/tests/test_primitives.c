// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_primitives.h"
#include "bc_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr, "primitive check failed line=%d\n", __LINE__); \
    goto cleanup; } } while (0)

/* Only public known answers. No private key files or captured traffic. */
static const uint8_t empty_digest[32] = {
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
    0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
    0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
};
static const uint8_t abc_digest[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
    0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
    0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
};
/* RFC 4231 section 4.2, zero-padded to the wrapper key size. */
static const uint8_t mac_answer[32] = {
    0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
    0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
    0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
    0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
};
/* RFC 7748 section 5.2, first iteration with public base point 9. */
static const uint8_t x_answer[32] = {
    0x42, 0x2c, 0x8e, 0x7a, 0x62, 0x27, 0xd7, 0xbc,
    0xa1, 0x35, 0x0b, 0x3e, 0x2b, 0xb7, 0x27, 0x9f,
    0x78, 0x97, 0xb8, 0x7b, 0xb6, 0x85, 0x4b, 0x78,
    0x3c, 0x60, 0xe8, 0x03, 0x11, 0xae, 0x30, 0x79,
};
/* Independent Python cryptography 50.0.0 ChaCha20Poly1305 known answer.
 * SHA256 of the entire synthetic ciphertext followed by its tag. */
static const uint8_t sealed_digest[32] = {
    0x14, 0xb1, 0x34, 0x99, 0xad, 0x8c, 0x16, 0x56,
    0xc9, 0xf4, 0xa4, 0xb3, 0xb3, 0x1f, 0x84, 0x27,
    0x85, 0xa4, 0xa8, 0xc1, 0x2c, 0x75, 0xf4, 0xa4,
    0xa1, 0x02, 0xac, 0x6b, 0xce, 0xd4, 0xa4, 0xef,
};
static bool wiped(const uint8_t *p, size_t n)
{
    uint8_t any = 0;
    for (size_t i = 0; i < n; ++i) any |= p[i];
    return any == 0;
}

static bool fixed_outputs(void)
{
    bool ok = false;
    uint8_t key[32] = {0}, out[32], other[32], pk[32], pk2[32], product[32];
    CHECK(bc_sha256(NULL, 0, out) && sodium_memcmp(out, empty_digest, 32) == 0);
    CHECK(bc_sha256((const uint8_t *)"abc", 3, out) && sodium_memcmp(out, abc_digest, 32) == 0);
    CHECK(!bc_sha256(NULL, 1, out) && wiped(out, 32));
    CHECK(!bc_sha256(NULL, 0, NULL));
    CHECK(!bc_sha256(out, 1, out));
    CHECK(!bc_sha256(out, SIZE_MAX, other));
    memset(key, 0x0b, 20);
    CHECK(bc_hmac256(key, (const uint8_t *)"Hi There", 8, out));
    CHECK(sodium_memcmp(out, mac_answer, 32) == 0);
    CHECK(bc_hmac256(key, NULL, 0, out));
    CHECK(!bc_hmac256(key, NULL, 1, out) && wiped(out, 32));
    CHECK(!bc_hmac256(NULL, key, 32, out) && wiped(out, 32));
    CHECK(!bc_hmac256(key, out, SIZE_MAX, other));
    CHECK(!bc_hmac256(key, NULL, 0, key) && key[0] == 0x0b);
    CHECK(!bc_hmac256(key, NULL, 0, NULL));
    sodium_memzero(key, sizeof key);
    key[0] = 9;
    CHECK(bc_x_public(key, pk) && sodium_memcmp(pk, x_answer, 32) == 0);
    CHECK(bc_x_shared(key, key, out) && sodium_memcmp(out, x_answer, 32) == 0);
    CHECK(!bc_random32(NULL));
    CHECK(bc_random32(key) && bc_random32(other));
    CHECK(sodium_memcmp(key, other, 32) != 0);
    CHECK(bc_x_public(key, pk) && bc_x_public(other, pk2));
    CHECK(bc_x_shared(key, pk2, product));
    CHECK(bc_x_shared(other, pk, out) && sodium_memcmp(out, product, 32) == 0);
    CHECK(!bc_x_public(NULL, out) && wiped(out, 32));
    CHECK(!bc_x_public(key, NULL));
    CHECK(!bc_x_public(key, key));
    CHECK(!bc_x_shared(key, pk, NULL));
    CHECK(!bc_x_shared(key, pk, key));
    CHECK(!bc_x_shared(NULL, pk, out) && wiped(out, 32));
    CHECK(!bc_x_shared(key, NULL, out) && wiped(out, 32));
    memset(pk, 0, 32);
    memset(out, 0xff, 32);
    CHECK(!bc_x_shared(key, pk, out) && wiped(out, 32));
    pk[0] = 1;
    memset(out, 0xff, 32);
    CHECK(!bc_x_shared(key, pk, out) && wiped(out, 32));
    ok = true;
cleanup:
    sodium_memzero(key, sizeof key);
    sodium_memzero(other, sizeof other);
    sodium_memzero(out, sizeof out);
    sodium_memzero(pk, sizeof pk);
    sodium_memzero(pk2, sizeof pk2);
    sodium_memzero(product, sizeof product);
    return ok;
}

static bool authenticated_encryption(void)
{
    bool ok = false;
    uint8_t key[32], digest[32], nonce[12], ad[13];
    uint8_t plain[BC_PRIMITIVE_MAX], sealed[BC_PRIMITIVE_MAX], out[BC_PRIMITIVE_MAX];
    size_t n = 0, m = 0;
    for (size_t i = 0; i < sizeof key; ++i) key[i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof nonce; ++i) nonce[i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof ad; ++i) ad[i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof plain; ++i) plain[i] = (uint8_t)i;
    CHECK(bc_aead_seal(key, nonce, ad, sizeof ad, plain, 257, sealed, sizeof sealed, &n));
    CHECK(n == 273 && bc_sha256(sealed, n, digest));
    CHECK(sodium_memcmp(digest, sealed_digest, sizeof digest) == 0);
    CHECK(bc_aead_open(key, nonce, ad, sizeof ad, sealed, n, out, 257, &m));
    CHECK(m == 257 && sodium_memcmp(plain, out, m) == 0);
    for (size_t i = 0; i < n; ++i) {
        sealed[i] ^= 1;
        memset(out, 0xff, 258);
        CHECK(!bc_aead_open(key, nonce, ad, sizeof ad, sealed, n, out, 257, &m));
        CHECK(m == 0 && wiped(out, 257) && out[257] == 0xff);
        sealed[i] ^= 1;
    }
    for (size_t i = 0; i < sizeof ad; ++i) {
        ad[i] ^= 1;
        CHECK(!bc_aead_open(key, nonce, ad, sizeof ad, sealed, n, out, sizeof out, &m));
        CHECK(!m && wiped(out, 257));
        ad[i] ^= 1;
    }
    for (size_t i = 0; i < sizeof nonce; ++i) {
        nonce[i] ^= 1;
        CHECK(!bc_aead_open(key, nonce, ad, sizeof ad, sealed, n, out, sizeof out, &m));
        CHECK(!m && wiped(out, 257));
        nonce[i] ^= 1;
    }
    for (size_t i = 0; i < sizeof key; ++i) {
        key[i] ^= 1;
        CHECK(!bc_aead_open(key, nonce, ad, sizeof ad, sealed, n, out, sizeof out, &m));
        CHECK(!m && wiped(out, 257));
        key[i] ^= 1;
    }
    CHECK(!bc_aead_open(key, nonce, ad, sizeof ad, sealed, n, out, 256, &m) && !m);
    CHECK(!bc_aead_open(key, nonce, ad, sizeof ad, sealed, n, sealed + 1, n - 1, &m) && !m);
    CHECK(!bc_aead_open(key, nonce, NULL, 1, sealed, n, out, sizeof out, &m) && !m);
    CHECK(!bc_aead_open(key, nonce, ad, sizeof ad, NULL, n, out, sizeof out, &m) && !m);
    CHECK(!bc_aead_open(key, nonce, ad, sizeof ad, sealed, n, NULL, sizeof out, &m) && !m);
    CHECK(!bc_aead_open(key, nonce, ad, sizeof ad, sealed, n, out, sizeof out, NULL));
    CHECK(!bc_aead_open(key, nonce, ad, sizeof ad, sealed, SIZE_MAX, out, sizeof out, &m) && !m);
    for (size_t i = 0; i < 16; ++i)
        CHECK(!bc_aead_open(key, nonce, NULL, 0, sealed, i, out, sizeof out, &m) && !m);
    CHECK(!bc_aead_seal(NULL, nonce, NULL, 0, plain, 1, sealed, sizeof sealed, &n) && !n);
    CHECK(!bc_aead_seal(key, NULL, NULL, 0, plain, 1, sealed, sizeof sealed, &n) && !n);
    CHECK(!bc_aead_seal(key, nonce, NULL, 1, plain, 1, sealed, sizeof sealed, &n) && !n);
    CHECK(!bc_aead_seal(key, nonce, ad, SIZE_MAX, plain, 1, sealed, sizeof sealed, &n) && !n);
    CHECK(!bc_aead_seal(key, nonce, NULL, 0, NULL, 1, sealed, sizeof sealed, &n) && !n);
    CHECK(!bc_aead_seal(key, nonce, NULL, 0, plain, 1, sealed, 16, &n) && !n);
    CHECK(!bc_aead_seal(key, nonce, NULL, 0, plain, 1, plain, sizeof plain, &n) && !n);
    CHECK(!bc_aead_seal(key, nonce, NULL, 0, plain, 1, key, sizeof key, &n) && !n);
    CHECK(!bc_aead_seal(key, nonce, NULL, 0, plain, SIZE_MAX, sealed, sizeof sealed, &n) && !n);
    CHECK(!bc_aead_seal(key, nonce, NULL, 0, plain, 16369, sealed, sizeof sealed, &n) && !n);
    CHECK(bc_random32(key));
    CHECK(bc_aead_seal(key, nonce, NULL, 0, NULL, 0, sealed, 16, &n) && n == 16);
    CHECK(bc_aead_open(key, nonce, NULL, 0, sealed, n, out, 0, &m) && !m);
    sealed[0] ^= 1;
    CHECK(!bc_aead_open(key, nonce, NULL, 0, sealed, n, out, 0, &m) && !m);
    ++nonce[0];
    CHECK(bc_aead_seal(key, nonce, plain, sizeof plain, plain, 16368, sealed, sizeof sealed, &n));
    CHECK(n == sizeof sealed && bc_aead_open(key, nonce, plain, sizeof plain,
                                              sealed, n, out, sizeof out, &m));
    CHECK(m == 16368 && sodium_memcmp(out, plain, m) == 0);
    ok = true;
cleanup:
    sodium_memzero(key, sizeof key);
    sodium_memzero(digest, sizeof digest);
    sodium_memzero(nonce, sizeof nonce);
    sodium_memzero(ad, sizeof ad);
    sodium_memzero(plain, sizeof plain);
    sodium_memzero(sealed, sizeof sealed);
    sodium_memzero(out, sizeof out);
    return ok;
}

int main(void)
{
    if (sodium_init() < 0 || !fixed_outputs() || !authenticated_encryption()) return EXIT_FAILURE;
    printf("primitives: %lu checks passed\n", checks);
    return EXIT_SUCCESS;
}

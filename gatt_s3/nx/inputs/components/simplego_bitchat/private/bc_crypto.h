// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SIMPLEGO_BC_CRYPTO_H
#define SIMPLEGO_BC_CRYPTO_H
#include <stddef.h>
#if defined(BC_HOST_SODIUM_ABI) && !defined(ESP_PLATFORM)
/* Linux test fallback for the Debian libsodium23 runtime without dev headers. */
int sodium_init(void);
void sodium_memzero(void *, size_t);
int sodium_memcmp(const void *, const void *, size_t);
int crypto_hash_sha256(unsigned char *, const unsigned char *, unsigned long long);
int crypto_sign_verify_detached(const unsigned char *, const unsigned char *,
                                unsigned long long, const unsigned char *);
int crypto_sign_detached(unsigned char *, unsigned long long *, const unsigned char *,
                         unsigned long long, const unsigned char *);
int crypto_sign_keypair(unsigned char *, unsigned char *);
int crypto_sign_seed_keypair(unsigned char *, unsigned char *, const unsigned char *);
#else
#include <sodium.h>
#endif
#endif

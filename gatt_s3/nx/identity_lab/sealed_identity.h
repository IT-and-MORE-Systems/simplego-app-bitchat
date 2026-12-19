// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SGBC_SEALED_IDENTITY_H
#define SGBC_SEALED_IDENTITY_H
#include "simplego_bitchat.h"

enum { SI_ID_LEN = 65, SI_BLOB_LEN = 1 + 24 + SI_ID_LEN + 16 };

/* The owner authenticates and protects this state independently of the blob.
 * Provide a unique wrapping key per namespace and generation. Never roll back
 * a committed digest, retire a generation twice, or reuse a revoked key. */
typedef struct {
    uint8_t scope[32], key[32], digest[32];
    uint64_t generation;
    bool provision;
} si_lease_t;

typedef struct {
    void *owner, *slot;
    bool (*checkout)(void *owner, si_lease_t *lease);
    bool (*commit)(void *owner, uint64_t generation, const uint8_t digest[32]);
    bool (*revoke)(void *owner); /* durable cryptographic erase, idempotent */
    bool (*nonce)(void *owner, uint8_t nonce[24]); /* local CSPRNG, ready gate */
    int (*read)(void *slot, uint8_t blob[SI_BLOB_LEN]); /* exact size or error */
    bool (*create)(void *slot, const uint8_t blob[SI_BLOB_LEN]);
    bool (*erase)(void *slot);
} si_binding_t;

/* One immutable, serialized owner per host profile including offline wipe.
 * Calls require host-initialized libsodium and an internal worker stack. */
int si_load(const si_binding_t *, const char *name, void *out, size_t *len);
int si_store(const si_binding_t *, const char *name, const void *buf, size_t len);
int si_wipe(const si_binding_t *);

/* Generate the exact callbacks for a static sgbc_host_t without global rebinding. */
#define SI_CALLBACKS(prefix, binding) \
    static int prefix##_load(const char *k, void *b, size_t *n) \
        { return si_load(&(binding), k, b, n); } \
    static int prefix##_store(const char *k, const void *b, size_t n) \
        { return si_store(&(binding), k, b, n); } \
    static int prefix##_wipe(void) { return si_wipe(&(binding)); }
#endif

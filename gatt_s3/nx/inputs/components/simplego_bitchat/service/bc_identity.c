// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_service.h"

typedef struct { uint8_t version, x[32], seed[32]; } identity_t;
_Static_assert(sizeof(identity_t) == 65, "identity schema");
static const char name[] = "identity.v1";

/* The host authenticates the complete sealed record and namespace. Missing
 * is the sole create condition. Corruption never causes a new identity. */
static bool load(const sgbc_host_t *h, identity_t *id, bool create)
{
    size_t n = sizeof *id;
    int status = h->load(name, id, &n);
    if (status == SGBC_NOT_FOUND && create) {
        id->version = 1;
        if (!bc_random32(id->x) || !bc_random32(id->seed) ||
            h->store(name, id, sizeof *id) != 0) return false;
    } else if (status || n != sizeof *id || id->version != 1) return false;
    static const uint8_t zero[32];
    return sodium_memcmp(id->x, zero, 32) != 0 && sodium_memcmp(id->seed, zero, 32) != 0 &&
           sodium_memcmp(id->x, id->seed, 32) != 0;
}

bool bc_open_identity(bc_run_t *s)
{
    identity_t id = {0};
    uint8_t x[32], ed[32], sk[64];
    bool ok = load(s->h, &id, true) && bc_x_public(id.x, x) &&
              crypto_sign_seed_keypair(ed, sk, id.seed) == 0 &&
              bc_direct_init(s->db, x, ed);
    sodium_memzero(&id, sizeof id);
    sodium_memzero(sk, sizeof sk);
    sodium_memzero(x, sizeof x);
    sodium_memzero(ed, sizeof ed);
    return ok;
}

bool bc_loan_key(bc_run_t *s, uint8_t *x, uint8_t *signing)
{
    identity_t id = {0};
    uint8_t pub[32];
    bool ok = load(s->h, &id, false);
    if (ok && x) {
        ok = bc_x_public(id.x, pub) && sodium_memcmp(s->db->local, pub, 32) == 0;
        if (ok) memcpy(x, id.x, 32);
    }
    if (ok && signing) ok = crypto_sign_seed_keypair(pub, signing, id.seed) == 0 &&
                            sodium_memcmp(s->db->signing, pub, 32) == 0;
    sodium_memzero(pub, sizeof pub);
    sodium_memzero(&id, sizeof id);
    if (!ok) {
        if (signing) sodium_memzero(signing, 64);
        if (x) sodium_memzero(x, 32);
        s->fatal = true;
    }
    return ok;
}

bool bc_uuid(uint8_t out[BC_UUID])
{
    static const char digits[] = "0123456789ABCDEF";
    uint8_t random[32];
    if (!bc_random32(random)) return false;
    random[6] = (uint8_t)((random[6] & 15u) | 64u);
    random[8] = (uint8_t)((random[8] & 63u) | 128u);
    size_t j = 0;
    for (size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[j++] = '-';
        out[j++] = (uint8_t)digits[random[i] >> 4];
        out[j++] = (uint8_t)digits[random[i] & 15u];
    }
    sodium_memzero(random, sizeof random);
    return true;
}

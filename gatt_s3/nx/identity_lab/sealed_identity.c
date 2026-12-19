// SPDX-License-Identifier: AGPL-3.0-only
#include "sealed_identity.h"
#include <string.h>
#if defined(BC_HOST_SODIUM_ABI) && !defined(ESP_PLATFORM)
#include "bc_crypto.h"
/* Linux runtime-only test ABI as used by the Step 3 component. */
int crypto_aead_xchacha20poly1305_ietf_encrypt(
    unsigned char *, unsigned long long *, const unsigned char *, unsigned long long,
    const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *,
    const unsigned char *);
int crypto_aead_xchacha20poly1305_ietf_decrypt(
    unsigned char *, unsigned long long *, unsigned char *, const unsigned char *,
    unsigned long long, const unsigned char *, unsigned long long, const unsigned char *,
    const unsigned char *);
#else
#include <sodium.h>
_Static_assert(crypto_aead_xchacha20poly1305_ietf_KEYBYTES == 32 &&
               crypto_aead_xchacha20poly1305_ietf_NPUBBYTES == 24 &&
               crypto_aead_xchacha20poly1305_ietf_ABYTES == 16, "XChaCha20-Poly1305 ABI");
#endif
static const uint8_t zero[32];
static const uint8_t label[] = "simplego.bitchat/identity.v1";
enum { AD_LEN = sizeof label + 2 + 32 + 8, HEADER = 25 };

static bool valid(const uint8_t *id)
{
    return id[0] == 1 && sodium_memcmp(id+1, zero, 32) &&
           sodium_memcmp(id+33, zero, 32) && sodium_memcmp(id+1, id+33, 32);
}

static bool checkout(const si_binding_t *b, si_lease_t *l, uint8_t *ad)
{
    if (!b || !b->checkout || !b->commit || !b->revoke || !b->nonce ||
        !b->read || !b->create || !b->erase || !b->checkout(b->owner,l) ||
        !l->generation || !sodium_memcmp(l->key,zero,32) ||
        !sodium_memcmp(l->scope,zero,32) ||
        (l->provision != (sodium_memcmp(l->digest,zero,32) == 0))) return false;
    memcpy(ad,label,sizeof label);
    ad[sizeof label] = 1;
    ad[sizeof label+1] = SI_ID_LEN;
    memcpy(ad+sizeof label+2,l->scope,32);
    for (unsigned i=0; i<8; ++i) ad[AD_LEN-i-1]=(uint8_t)(l->generation >> (8u*i));
    return true;
}

/* Data is durable before the owner atomically seals the commitment. A crash
 * between those steps leaves at most one authenticated candidate in a slot
 * with a fresh, as-yet uncommitted key. Never replace an existing object. */
int si_load(const si_binding_t *b, const char *name, void *out, size_t *len)
{
    if (!out || !len || *len < SI_ID_LEN) return SGBC_INVALID;
    sodium_memzero(out, SI_ID_LEN);
    *len = 0;
    si_lease_t l = {0};
    uint8_t ad[AD_LEN], blob[SI_BLOB_LEN]={0}, digest[32], plain[SI_ID_LEN]={0};
    unsigned long long n=0;
    int result=SGBC_INVALID;
    if (!name || strcmp(name,"identity.v1") || !checkout(b,&l,ad)) goto done;
    int read_status=b->read(b->slot,blob);
    if (read_status == SGBC_NOT_FOUND && l.provision) {
        result=SGBC_NOT_FOUND;
        goto done;
    }
    if (read_status || blob[0]!=1 || crypto_hash_sha256(digest,blob,sizeof blob) ||
        (!l.provision && sodium_memcmp(digest,l.digest,32)) ||
        crypto_aead_xchacha20poly1305_ietf_decrypt(plain,&n,NULL,blob+HEADER,
            SI_BLOB_LEN-HEADER,ad,sizeof ad,blob+1,l.key) ||
        n!=SI_ID_LEN || !valid(plain)) goto done;
    if (l.provision && !b->commit(b->owner,l.generation,digest)) goto done;
    memcpy(out,plain,SI_ID_LEN);
    *len=SI_ID_LEN;
    result=SGBC_OK;
done:
    sodium_memzero(&l,sizeof l);
    sodium_memzero(plain,sizeof plain);
    sodium_memzero(blob,sizeof blob);
    sodium_memzero(ad,sizeof ad);
    sodium_memzero(digest,sizeof digest);
    return result;
}

int si_store(const si_binding_t *b, const char *name, const void *buf, size_t len)
{
    si_lease_t l={0};
    uint8_t ad[AD_LEN], blob[SI_BLOB_LEN]={1}, check[SI_BLOB_LEN]={0}, digest[32];
    unsigned long long n=0;
    int result=SGBC_INVALID;
    if (!name || strcmp(name,"identity.v1") || !buf || len!=SI_ID_LEN ||
        !valid(buf) || !checkout(b,&l,ad) || !l.provision ||
        b->read(b->slot,check)!=SGBC_NOT_FOUND || !b->nonce(b->owner,blob+1) ||
        !sodium_memcmp(blob+1,zero,24) ||
        crypto_aead_xchacha20poly1305_ietf_encrypt(blob+HEADER,&n,buf,len,
            ad,sizeof ad,NULL,blob+1,l.key) || n!=SI_BLOB_LEN-HEADER ||
        crypto_hash_sha256(digest,blob,sizeof blob) || !b->create(b->slot,blob) ||
        b->read(b->slot,check)!=SGBC_OK || sodium_memcmp(check,blob,sizeof blob) ||
        !b->commit(b->owner,l.generation,digest)) goto done;
    result=SGBC_OK;
done:
    sodium_memzero(&l,sizeof l);
    sodium_memzero(blob,sizeof blob);
    sodium_memzero(check,sizeof check);
    sodium_memzero(ad,sizeof ad);
    sodium_memzero(digest,sizeof digest);
    return result;
}

int si_wipe(const si_binding_t *b)
{
    uint8_t check[SI_BLOB_LEN]={0};
    bool ok=b && b->revoke && b->erase && b->read && b->revoke(b->owner) &&
            b->erase(b->slot) && b->read(b->slot,check)==SGBC_NOT_FOUND;
    sodium_memzero(check,sizeof check);
    return ok ? SGBC_OK : SGBC_INVALID;
}

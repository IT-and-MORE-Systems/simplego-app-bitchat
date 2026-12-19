// SPDX-License-Identifier: AGPL-3.0-only
#define _GNU_SOURCE
#include "bc_service.h"
#include "sealed_nvs.h"
#include <stdio.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdlib.h>
#include <errno.h>

#define CHECK(test) do { if (!(test)) {fprintf(stderr,"failed at line %d\n",__LINE__);     exit(1);} ++checks; } while(0)
static unsigned checks, boots;
static nvs_handle_t handle=2;
static const char file[]="object";
typedef struct {
    si_lease_t l;
    bool revoked;
    uint8_t expected[96];
} owner_t;
static owner_t *owner;
static bool locked, refuse_claim, no_entropy, refuse_revoke;
static bool fail_read, fail_create, fail_commit, fail_erase, flip_read;

static bool checkout(void *p,si_lease_t *out)
{
    owner_t *v=p;
    if (v->revoked || locked) return false;
    *out=v->l;
    return true;
}
static bool claim(void *p,uint64_t gen,const uint8_t digest[32])
{
    owner_t *v=p;
    if (refuse_claim || v->revoked || !v->l.provision || gen!=v->l.generation) return false;
    memcpy(v->l.digest,digest,32);
    v->l.provision=false;
    return true;
}
static bool retire_key(void *p)
{
    owner_t *v=p;
    if (refuse_revoke) return false;
    sodium_memzero(&v->l,sizeof v->l);
    v->revoked=true;
    return true;
}
static bool nonce(void *p,uint8_t out[24])
{
    uint8_t t[32];
    bool ok=p && !no_entropy && bc_random32(t);
    if (ok) memcpy(out,t,24);
    sodium_memzero(t,sizeof t);
    return ok;
}
static void provision(uint64_t generation)
{
    CHECK(owner->revoked);
    owner->l.generation=generation;
    CHECK(bc_random32(owner->l.scope));
    CHECK(bc_random32(owner->l.key));
    owner->l.provision=true;
    owner->revoked=false;
}

/* Durable test slot. Retain only the authenticated ciphertext across child
 * process restarts. The separate owner is a simulated trusted authority. */
int nvs_get_blob(nvs_handle_t h,const char *name,void *out,size_t *n)
{
    if (fail_read || h!=2 || strcmp(name,"identity.v1")) return MOCK_ERROR;
    int fd=open(file,O_RDONLY|O_NOFOLLOW);
    if (fd<0) return errno==ENOENT?ESP_ERR_NVS_NOT_FOUND:MOCK_ERROR;
    struct stat s;
    CHECK(fstat(fd,&s)==0);
    int rc=ESP_OK;
    if (out && ((size_t)s.st_size>*n || read(fd,out,s.st_size)!=s.st_size)) rc=MOCK_ERROR;
    if (out && flip_read) ((uint8_t *)out)[7]^=1;
    *n=s.st_size;
    CHECK(close(fd)==0);
    return rc;
}
int nvs_set_blob(nvs_handle_t h,const char *name,const void *in,size_t n)
{
    if (fail_create || h!=2 || strcmp(name,"identity.v1")) return MOCK_ERROR;
    int fd=open("pending",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    CHECK(fd>=0);
    CHECK(write(fd,in,n)==(ssize_t)n && fsync(fd)==0 && close(fd)==0);
    CHECK(rename("pending",file)==0);
    return ESP_OK;
}
int nvs_erase_key(nvs_handle_t h,const char *name)
{
    if (fail_erase || h!=2 || strcmp(name,"identity.v1")) return MOCK_ERROR;
    if (unlink(file)==0) return ESP_OK;
    return errno==ENOENT?ESP_ERR_NVS_NOT_FOUND:MOCK_ERROR;
}
int nvs_commit(nvs_handle_t h) {return h==2 && !fail_commit ? ESP_OK : MOCK_ERROR;}
static si_binding_t binding={.slot=&handle,.checkout=checkout,.commit=claim,.revoke=retire_key,
    .nonce=nonce,.read=si_nvs_read,.create=si_nvs_create,.erase=si_nvs_erase};
SI_CALLBACKS(host,binding)
static const sgbc_host_t host={.load=host_load,.store=host_store,.wipe_all=host_wipe};

enum mode { FIRST, SAME, DIFFERENT, DENIED };
static void boot(enum mode mode)
{
    pid_t pid=fork();
    CHECK(pid>=0);
    if (pid==0) {
        static bc_run_t run;
        static bc_direct_t db;
        run.h=&host;
        run.db=&db;
        CHECK(sodium_init()>=0);
        bool ok=bc_open_identity(&run);
        CHECK(ok==(mode!=DENIED));
        if (ok) {
            uint8_t x[32],sig[64],pub[32],zero[64]={0};
            CHECK(bc_loan_key(&run,x,sig));
            CHECK(bc_x_public(x,pub) && !sodium_memcmp(pub,db.local,32));
            CHECK(!sodium_memcmp(sig+32,db.signing,32));
            if (mode!=FIRST) {
                CHECK((sodium_memcmp(owner->expected,db.local,32)==0)==(mode==SAME));
                CHECK((sodium_memcmp(owner->expected+32,db.signing,32)==0)==(mode==SAME));
                CHECK((sodium_memcmp(owner->expected+64,db.fingerprint,32)==0)==(mode==SAME));
            }
            memcpy(owner->expected,db.local,32);
            memcpy(owner->expected+32,db.signing,32);
            memcpy(owner->expected+64,db.fingerprint,32);
            for (size_t i=0;i<BC_SESSION_COUNT;++i) CHECK(!db.slots[i].used);
            locked=true;
            CHECK(!bc_loan_key(&run,x,sig) && run.fatal);
            CHECK(!sodium_memcmp(x,zero,32) && !sodium_memcmp(sig,zero,64));
            sodium_memzero(pub,32);
        }
        sodium_memzero(&db,sizeof db);
        _exit(0);
    }
    int status=0;
    CHECK(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
    ++boots;
}
int main(void)
{
    struct rlimit zero={0,0};
    CHECK(!setrlimit(RLIMIT_CORE,&zero) && sodium_init()>=0);
    owner=mmap(NULL,sizeof *owner,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    CHECK(owner!=MAP_FAILED);
    binding.owner=owner;
    owner->revoked=true;
    provision(1);
    uint8_t blob[SI_BLOB_LEN+1]={0},newer[SI_BLOB_LEN],plain[SI_ID_LEN]={1},zeroes[SI_ID_LEN]={0};
    size_t n=sizeof plain;
    CHECK(host_load("bad",plain,&n)==SGBC_INVALID && !n);
    n=64;
    CHECK(host_load("identity.v1",plain,&n)==SGBC_INVALID);
    CHECK(host_store("identity.v1",plain,65)==SGBC_INVALID);
    no_entropy=true; boot(DENIED); no_entropy=false;
    fail_create=true; boot(DENIED); fail_create=false;
    fail_read=true; boot(DENIED); fail_read=false;
    locked=true; boot(DENIED); locked=false;
    CHECK(owner->l.provision && si_nvs_read(&handle,blob)==SGBC_NOT_FOUND);
    boot(FIRST);
    CHECK(!owner->l.provision && si_nvs_read(&handle,blob)==0);
    for (unsigned i=0;i<5;++i) boot(SAME);
    n=sizeof plain;
    CHECK(host_load("identity.v1",plain,&n)==0 && n==sizeof plain);
    CHECK(!memmem(blob,SI_BLOB_LEN,plain+1,32) && !memmem(blob,SI_BLOB_LEN,plain+33,32));
    CHECK(host_store("identity.v1",plain,n)==SGBC_INVALID);
    CHECK(!si_nvs_create(&handle,blob));
    sodium_memzero(plain,sizeof plain);

    owner->l.scope[7]^=1; boot(DENIED); owner->l.scope[7]^=1;
    owner->l.key[5]^=1; boot(DENIED); owner->l.key[5]^=1;
    ++owner->l.generation; boot(DENIED); --owner->l.generation;
    owner->l.digest[1]^=1; boot(DENIED); owner->l.digest[1]^=1;
    for (size_t i=0;i<SI_BLOB_LEN;++i) {
        blob[i]^=1;
        CHECK(nvs_set_blob(handle,"identity.v1",blob,SI_BLOB_LEN)==0);
        n=sizeof plain;
        memset(plain,1,n);
        CHECK(host_load("identity.v1",plain,&n)==SGBC_INVALID && !n &&
              !sodium_memcmp(plain,zeroes,sizeof plain));
        blob[i]^=1;
    }
    CHECK(nvs_set_blob(handle,"identity.v1",blob,SI_BLOB_LEN-1)==0); boot(DENIED);
    CHECK(nvs_set_blob(handle,"identity.v1",blob,SI_BLOB_LEN+1)==0); boot(DENIED);
    CHECK(!unlink(file)); boot(DENIED);
    CHECK(!si_nvs_create(NULL,blob) && si_nvs_create(&handle,blob)); boot(SAME);
    refuse_revoke=true;
    CHECK(host_wipe()==SGBC_INVALID);
    refuse_revoke=false;
    boot(SAME);
    fail_erase=true;
    CHECK(host_wipe()==SGBC_INVALID && owner->revoked);
    fail_erase=false;
    boot(DENIED);
    CHECK(host_wipe()==0 && host_wipe()==0);
    boot(DENIED);
    provision(2);
    refuse_claim=true; boot(DENIED); boot(DENIED); refuse_claim=false;
    CHECK(si_nvs_read(&handle,newer)==0 && owner->l.provision);
    /* No pinned digest yet. Exercise the AEAD independently for this interrupted
     * first creation, and ensure the owner does not pin unverified data. */
    for (size_t i=0;i<SI_BLOB_LEN;++i) {
        newer[i]^=1;
        CHECK(nvs_set_blob(handle,"identity.v1",newer,SI_BLOB_LEN)==0);
        n=sizeof plain;
        CHECK(host_load("identity.v1",plain,&n)==SGBC_INVALID && !n &&
              owner->l.provision && !sodium_memcmp(plain,zeroes,sizeof plain));
        newer[i]^=1;
    }
    CHECK(nvs_set_blob(handle,"identity.v1",newer,SI_BLOB_LEN)==0);
    boot(DIFFERENT); boot(SAME);
    CHECK(nvs_set_blob(handle,"identity.v1",blob,SI_BLOB_LEN)==0); boot(DENIED);
    CHECK(nvs_set_blob(handle,"identity.v1",newer,SI_BLOB_LEN)==0); boot(SAME);
    CHECK(host_wipe()==0);
    provision(3);
    fail_commit=true; boot(DENIED); fail_commit=false;
    boot(DIFFERENT); boot(SAME);
    CHECK(host_wipe()==0);
    provision(4);
    flip_read=true; boot(DENIED); flip_read=false;
    boot(DIFFERENT); boot(SAME);
    CHECK(host_wipe()==0 && si_nvs_read(&handle,blob)==SGBC_NOT_FOUND);
    sodium_memzero(owner,sizeof *owner);
    CHECK(!munmap(owner,sizeof *owner));
    printf("PASS fresh_processes=%u parent_checks=%u tampered_positions_per_state=%u states=2 hardware=0\n",
           boots,checks,(unsigned)SI_BLOB_LEN);
}

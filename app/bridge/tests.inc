#include <assert.h>
int live_test(void){
    assert(state==SGBC_OFF&&!count&&!app.count&&port==INVALID_HANDLE_VALUE);
    uint8_t key[32]={0},b[SEALED]={0};Packet a={.magic=MAGIC,.op=POST,.n=BLOCK},r={0};
#ifndef BRIDGE_TEST
    assert(secret(L"android.dpapi",pinned_fp)&&secret(L"pair.dpapi",key));
#else
    pinned_fp[0]=1;
#endif
    assert(init_crypto(key));SecureZeroMemory(key,sizeof key);
    assert(BCryptGenRandom(NULL,b,12,BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0);
    int n=HEADER+a.n;
    assert(crypt_packet(&a,b,n,true)&&crypt_packet(&r,b,n,false)&&shape(&r,n)&&!memcmp(&a,&r,n));
    b[12]^=1;assert(!crypt_packet(&r,b,n,false));
    assert(!shape(&a,n-1));a.kind=1;a.total=FILE_CAP;assert(chunk(&a,0,FILE_CAP)&&!chunk(&a,1,FILE_CAP));
    disconnect();
#ifdef BRIDGE_TEST
    run_checks();
#endif
    assert(port==INVALID_HANDLE_VALUE);return 0;
}


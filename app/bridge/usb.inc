// Windows worker only. Exclusive COM6, no device enumeration, no reset commands.
#include <bcrypt.h>
#include <wincrypt.h>
static HANDLE port=INVALID_HANDLE_VALUE;
static BCRYPT_ALG_HANDLE alg;
static BCRYPT_KEY_HANDLE aes;
static uint8_t cookie[16],pinned_fp[32];
static uint32_t seq;
#ifndef BRIDGE_TEST
static bool secret(const wchar_t *name,uint8_t out[32]){
    wchar_t file[MAX_PATH];DWORD n=GetModuleFileNameW(NULL,file,MAX_PATH);
    if(!n||n>=MAX_PATH-50)return false;
    wchar_t *slash=wcsrchr(file,L'\\');if(!slash)return false;
    wcscpy(slash+1,L"bridge\\");wcscat(file,name);
    HANDLE f=CreateFileW(file,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if(f==INVALID_HANDLE_VALUE)return false;
    BYTE data[1024];DWORD got=0;
    BOOL ok=ReadFile(f,data,sizeof data,&got,NULL);CloseHandle(f);
    DATA_BLOB input={got,data},result={0};
    if(!ok||got==sizeof data||!CryptUnprotectData(&input,NULL,NULL,NULL,NULL,CRYPTPROTECT_UI_FORBIDDEN,&result))return false;
    ok=result.cbData==32;
    if(ok)memcpy(out,result.pbData,32);
    SecureZeroMemory(result.pbData,result.cbData);LocalFree(result.pbData);return ok;
}
#endif
static bool init_crypto(const uint8_t key[32]){
    return BCryptOpenAlgorithmProvider(&alg,BCRYPT_AES_ALGORITHM,NULL,0)==0&&
        BCryptSetProperty(alg,BCRYPT_CHAINING_MODE,(PUCHAR)BCRYPT_CHAIN_MODE_GCM,sizeof(BCRYPT_CHAIN_MODE_GCM),0)==0&&
        BCryptGenerateSymmetricKey(alg,&aes,NULL,0,(PUCHAR)key,32,0)==0;
}
static bool crypt_packet(Packet *p,uint8_t *b,int n,bool seal){
    if(n<(int)HEADER||n>(int)HEADER+BLOCK)return false;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce=b;info.cbNonce=12;info.pbTag=b+12+n;info.cbTag=16;
    ULONG wrote=0;
    NTSTATUS rc=seal?BCryptEncrypt(aes,(PUCHAR)p,n,&info,NULL,0,b+12,n,&wrote,0):
        BCryptDecrypt(aes,b+12,n,&info,NULL,0,(PUCHAR)p,sizeof *p,&wrote,0);
    return rc==0&&wrote==(ULONG)n;
}
static void disconnect(void){
    if(port!=INVALID_HANDLE_VALUE){CloseHandle(port);port=INVALID_HANDLE_VALUE;}
    if(aes)BCryptDestroyKey(aes);
    if(alg)BCryptCloseAlgorithmProvider(alg,0);
    alg=NULL;aes=NULL;SecureZeroMemory(cookie,16);seq=0;
}
#ifndef BRIDGE_TEST
static bool open_usb(void){
    uint8_t key[32]={0};
    bool ok=secret(L"pair.dpapi",key)&&init_crypto(key);
    SecureZeroMemory(key,sizeof key);
    if(!ok)return false;
    port=CreateFileW(L"\\\\.\\COM6",GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,0,NULL);
    if(port==INVALID_HANDLE_VALUE)return false;
    DCB c={.DCBlength=sizeof c,.BaudRate=115200,.fBinary=1,.ByteSize=8,.Parity=NOPARITY,
           .StopBits=ONESTOPBIT,.fDtrControl=DTR_CONTROL_DISABLE,.fRtsControl=RTS_CONTROL_DISABLE};
    COMMTIMEOUTS timeouts={MAXDWORD,MAXDWORD,60,0,1800};
    return SetCommState(port,&c)&&SetCommTimeouts(port,&timeouts);
}
static bool write_usb(const char *data,size_t n){
    DWORD sent=0;return WriteFile(port,data,(DWORD)n,&sent,NULL)&&sent==n;
}
static int read_usb(char *line){
    ULONGLONG until=GetTickCount64()+2700;size_t n=0;
    while(GetTickCount64()<until){
        char b[256];DWORD got=0;
        if(!ReadFile(port,b,sizeof b,&got,NULL))return -1;
        for(DWORD j=0;j<got;j++){
            if(b[j]=='\r')continue;
            if(b[j]=='\n'){
                if(!n)continue;
                if(n==15&&!memcmp(line,"CONSOLE ready=1",15)){n=0;continue;}
                if(j+1!=got)return -1;
                line[n]=0;return (int)n;
            }
            if(n>=HEX_CAP-1)return -1;
            line[n++]=b[j];
        }
    }
    return -1;
}
#else
static bool open_usb(void);
static bool write_usb(const char *,size_t);
static int read_usb(char *);
#endif
static bool hello(void){
    char line[HEX_CAP];
    return write_usb("BCAPP1\n",7)&&read_usb(line)==39&&!memcmp(line,"BCAPP1 ",7)&&
        unhex(cookie,line+7,32)==16;
}
static bool rpc(Packet *p,Packet *r){
    uint8_t b[SEALED],nonce[12];char line[HEX_CAP];bool ok=false;
    if(p->n>BLOCK||BCryptGenRandom(NULL,b,12,BCRYPT_USE_SYSTEM_PREFERRED_RNG)!=0)return false;
    p->magic=MAGIC;p->seq=++seq;memcpy(p->cookie,cookie,16);
    b[0]&=127;memcpy(nonce,b,12);nonce[0]|=128;
    int n=HEADER+p->n;
    if(!crypt_packet(p,b,n,true))goto done;
    line[0]='!';hexout(line+1,b,n+28);line[1+2*(n+28)]='\n';
    if(!write_usb(line,2+2*(n+28)))goto done;
    n=read_usb(line);if(n<2||line[0]!='!')goto done;
    n=unhex(b,line+1,n-1);
    memset(r,0,sizeof *r);
    ok=n>=28&&!memcmp(b,nonce,12)&&crypt_packet(r,b,n-28,false)&&shape(r,n-28)&&
        r->seq==seq&&!memcmp(r->cookie,cookie,16)&&r->state<=SGBC_ERROR;
done:
    SecureZeroMemory(b,sizeof b);SecureZeroMemory(line,sizeof line);return ok;
}


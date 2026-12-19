#include <commdlg.h>
#include <mmsystem.h>
#include "codec.h"
static SRWLOCK pool_lock=SRWLOCK_INIT;
typedef struct {uint64_t id;unsigned kind;size_t n;uint8_t data[FILE_CAP];} Blob;
static Blob pool[52];
static uint64_t counter;
static uint64_t store(unsigned kind,const uint8_t *p,size_t n){
    uint64_t id=0;
    if(!p||!n||n>FILE_CAP||(kind!=PHOTO&&kind!=VOICE))return 0;
    AcquireSRWLockExclusive(&pool_lock);
    for(unsigned i=0;i<52;i++)if(!pool[i].id){
        Blob *b=pool+i;b->id=id=++counter;b->n=n;b->kind=kind;memcpy(b->data,p,n);break;
    }
    ReleaseSRWLockExclusive(&pool_lock);return id;
}
static const uint8_t *borrow(uint64_t id,unsigned k,size_t *n){
    const uint8_t *data=NULL;
    AcquireSRWLockShared(&pool_lock);
    for(unsigned i=0;i<52;i++)if(id&&id==pool[i].id&&k==pool[i].kind){
        *n=pool[i].n;data=pool[i].data;break;
    }
    ReleaseSRWLockShared(&pool_lock);return data;
}
static void release(uint64_t id){
    AcquireSRWLockExclusive(&pool_lock);
    for(unsigned i=0;i<52;i++)if(id&&id==pool[i].id)SecureZeroMemory(pool+i,sizeof(Blob));
    ReleaseSRWLockExclusive(&pool_lock);
}
static void pick(unsigned k){
    uint64_t ticket=picker_ticket(),id=0;
    wchar_t path[MAX_PATH]={0};
    OPENFILENAMEW o={.lStructSize=sizeof o,.hwndOwner=GetActiveWindow(),.lpstrFile=path,.nMaxFile=MAX_PATH,
        .lpstrFilter=k==PHOTO?L"JPEG\0*.jpg;*.jpeg\0":L"AAC / MP4\0*.m4a;*.mp4\0",
        .Flags=OFN_NOCHANGEDIR|OFN_DONTADDTORECENT|OFN_FILEMUSTEXIST|OFN_PATHMUSTEXIST};
    if(GetOpenFileNameW(&o)){
        HANDLE f=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
        if(f!=INVALID_HANDLE_VALUE){
            uint8_t data[FILE_CAP+1];DWORD n=0;
            if(ReadFile(f,data,sizeof data,&n,NULL))id=store(k,data,n);
            SecureZeroMemory(data,sizeof data);CloseHandle(f);
        }
        if(!id)notice("Datei prüfen · maximal 15 KiB");
    }
    SecureZeroMemory(path,sizeof path);picked(ticket,id,k);
}
static uint8_t wave[44+32000*20];
static void cancel(void){PlaySoundW(NULL,NULL,0);SecureZeroMemory(wave,sizeof wave);}
static void close_pipe(HANDLE h){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
static bool decode_audio(const uint8_t *data,DWORD size){
    SECURITY_ATTRIBUTES sa={sizeof sa,NULL,TRUE};
    HANDLE rd=NULL,wr=NULL,src=NULL,dst=NULL;
    PROCESS_INFORMATION pi={0};DWORD n=0,len=44,rc=1;
    bool ok=false;
    wchar_t cmd[]=L"\"ffmpeg.exe\" -nostdin -loglevel quiet -protocol_whitelist pipe -f mov -i pipe:0 -map 0:a:0 -t 19 -ac 1 -ar 16000 -f s16le pipe:1";
    if(!CreatePipe(&src,&wr,&sa,32768)||!CreatePipe(&rd,&dst,&sa,65536)||
       !SetHandleInformation(wr,HANDLE_FLAG_INHERIT,0)||!SetHandleInformation(rd,HANDLE_FLAG_INHERIT,0))goto done;
    STARTUPINFOW si={.cb=sizeof si,.dwFlags=STARTF_USESTDHANDLES,.hStdInput=src,.hStdOutput=dst,
       .hStdError=CreateFileW(L"NUL",GENERIC_WRITE,FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,NULL)};
    BOOL spawned=CreateProcessW(CODEC,cmd,NULL,NULL,TRUE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi);
    close_pipe(si.hStdError);
    if(!spawned)goto done;
    close_pipe(src);src=NULL;close_pipe(dst);dst=NULL;
    if(!WriteFile(wr,data,size,&n,NULL)||n!=size)goto done;
    close_pipe(wr);wr=NULL;
    ULONGLONG until=GetTickCount64()+3500;
    while(GetTickCount64()<until){
        DWORD avail=0;
        if(!PeekNamedPipe(rd,NULL,0,NULL,&avail,NULL))break;
        if(!avail){Sleep(4);continue;}
        if(avail>sizeof wave-len||!ReadFile(rd,wave+len,avail,&n,NULL))goto done;
        len+=n;
    }
    ok=WaitForSingleObject(pi.hProcess,100)==WAIT_OBJECT_0&&GetExitCodeProcess(pi.hProcess,&rc)&&!rc&&len>44;
    if(ok){
        uint32_t h[]={0x46464952,len-8,0x45564157,0x20746d66,16,65537,16000,32000,1048578,0x61746164,len-44};
        memcpy(wave,h,sizeof h);
    }
done:
    if(pi.hProcess&&WaitForSingleObject(pi.hProcess,0)==WAIT_TIMEOUT)TerminateProcess(pi.hProcess,1);
    close_pipe(pi.hProcess);close_pipe(pi.hThread);close_pipe(rd);close_pipe(wr);close_pipe(src);close_pipe(dst);
    return ok;
}
static void play(uint64_t id){
    size_t n;const uint8_t *p=borrow(id,VOICE,&n);cancel();
    if(!p||!decode_audio(p,(DWORD)n)||!PlaySoundW((LPCWSTR)wave,NULL,SND_MEMORY|SND_ASYNC|SND_NODEFAULT)){
        cancel();notice("Audio nicht verfügbar");
    }
}

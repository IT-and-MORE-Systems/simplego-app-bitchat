// SPDX-License-Identifier: AGPL-3.0-only
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#include <stdatomic.h>
#include "app.h"
#include "protocol.h"
#include "usb.inc"
#include "files.inc"
static SRWLOCK mutex=SRWLOCK_INIT;
#define lock_data() AcquireSRWLockExclusive(&mutex)
#define unlock_data() ReleaseSRWLockExclusive(&mutex)
static HANDLE worker;
static atomic_int state,reason;
static atomic_bool stopping;
static sgbc_host_t host;
static sgbc_peer_t roster[CONTACT_MAX];
static unsigned count;
static bool media,route;
static uint32_t epoch;
static uint64_t serial_id,media_id,complete;
static bool success;
static struct {uint64_t wire,local;} ids[64];
typedef struct {Packet p;uint8_t content[FILE_CAP];} Job;
static Job pending;
static bool matches(const uint8_t *fp){return !memcmp(fp,pinned_fp,32);}
static int lookup(const uint8_t *fp){
    for(unsigned i=0;i<count;i++)if(!memcmp(roster[i].fingerprint,fp,32))return (int)i;
    return -1;
}
static bool proof(const uint8_t *fp){
    int i=lookup(fp);
    return route&&matches(fp)&&i>=0&&roster[i].session_active&&roster[i].signing_proof;
}
bool live_media_allowed(const uint8_t *fp){
    lock_data();bool ok=proof(fp)&&media;unlock_data();return ok;
}
bool live_known(const uint8_t *fp){return matches(fp);}
const char *live_status(void){
    switch(reason){
    case 1:return "USB-Port nicht verfügbar";
    case 2:return "USB-Brücke nicht bereit";
    case 3:return "OFF unbestätigt";
    case 4:return "Mesh ist aus";
    case 5:return "Referenz fehlt";
    default:return "USB getrennt";
    }
}
static uint64_t utc(void){
    FILETIME t;GetSystemTimeAsFileTime(&t);
    return (((uint64_t)t.dwHighDateTime<<32)|t.dwLowDateTime)/10000-11644473600000ULL;
}
static void lost(void){
    SecureZeroMemory(roster,sizeof roster);count=epoch=0;media=route=false;
}
static bool accept_peer(Packet *r){
    if(r->kind>SGBC_PEER_LEFT||r->n>SGBC_NICK_MAX||r->status>3||r->status==2||memchr(r->data,0,r->n))return false;
    int i=lookup(r->fp);
    if(r->kind==SGBC_PEER_LEFT){
        if(i>=0){roster[i]=roster[--count];SecureZeroMemory(roster+count,sizeof *roster);}
        if(matches(r->fp))media=false;
        return true;
    }
    if(!route)return true;
    if(i<0){if(count>=CONTACT_MAX)return false;i=(int)count++;}
    sgbc_peer_t *p=roster+i;memset(p,0,sizeof *p);
    memcpy(p->fingerprint,r->fp,32);memcpy(p->nickname,r->data,r->n);
    p->session_active=r->status&1;p->signing_proof=r->status==3;
    if(matches(r->fp)&&!p->signing_proof)media=false;
    return true;
}
static bool event(Packet *r){
    if(r->status==255)return false;
    lock_data();
    if(!r->connected||epoch!=r->epoch)lost();
    if(r->connected&&r->epoch){route=true;epoch=r->epoch;}
    bool ok=true;
    switch(r->op){
    case POLL:media=r->kind==1&&proof(pinned_fp);break;
    case PEER:ok=accept_peer(r);break;
    case MESSAGE:
        if(r->kind>1||!r->n||r->n>BLOCK||memchr(r->data,0,r->n)){ok=false;break;}
        if(route&&lookup(r->fp)>=0&&(!r->kind||proof(r->fp))){
            sgbc_message_t m={.text=(char*)r->data,.text_len=r->n,.timestamp_ms=r->stamp,.is_private=r->kind};
            memcpy(m.peer_fp,r->fp,32);host.on_message(&m);
        }
        break;
    case DELIVERY:
        if(r->kind>SGBC_FAILED||!r->id){ok=false;break;}
        for(unsigned j=0;j<64;j++)if(ids[j].wire==r->id){
            host.on_delivery(ids[j].local,r->kind);
            if(r->kind>=SGBC_READ)ids[j].wire=0;
            break;
        }
        break;
    case SUBMITTED:
        if(!media_id||media_id!=r->id||r->kind>1)ok=false;
        else {complete=media_id;success=r->kind==1;}
        break;
    default:ok=false;
    }
    unlock_data();return ok;
}
#define exchange_packet rpc
#ifdef BRIDGE_TEST
#include "mock.inc"
#endif
static bool download_file(Packet *e){
    if(!e->total||e->total>FILE_CAP||!matches(e->fp)||(e->kind!=PHOTO&&e->kind!=VOICE))return false;
    uint8_t content[FILE_CAP];bool ok=true;
    Packet p={.op=FILE_GET,.total=e->total,.kind=e->kind,.epoch=e->epoch},r={0};
    while(p.offset<p.total){
        if(stopping||!exchange_packet(&p,&r)||r.status||r.op!=FILE_GET||r.kind!=p.kind||
           r.epoch!=e->epoch||!matches(r.fp)||!chunk(&r,p.offset,p.total)){ok=false;break;}
        memcpy(content+p.offset,r.data,r.n);p.offset+=r.n;
    }
    lock_data();bool allowed=proof(e->fp)&&r.connected&&epoch==e->epoch;unlock_data();
    if(ok&&allowed&&!stopping)ok=receive_file(e->fp,e->kind,content,e->total);
    SecureZeroMemory(content,sizeof content);SecureZeroMemory(&r,sizeof r);return ok;
}
static bool send_job(Job *j){
    Packet r={0},*p=&j->p;
    if(p->op==POST){
        uint64_t id=p->id;
        if(!exchange_packet(p,&r)||r.op!=POST)return false;
        if(r.status||!r.id)host.on_delivery(id,SGBC_FAILED);
        else {ids[id%64].wire=r.id;ids[id%64].local=id;}
        return true;
    }
    while(!stopping&&p->offset<p->total){
        p->n=(uint16_t)(p->total-p->offset);if(p->n>BLOCK)p->n=BLOCK;
        memcpy(p->data,j->content+p->offset,p->n);
        if(!exchange_packet(p,&r)||r.op!=FILE_PUT)return false;
        if(r.status){
            lock_data();complete=media_id;success=false;unlock_data();
            return !p->offset;
        }
        p->offset+=p->n;
    }
    return true;
}
static bool stop_device(void){
    ULONGLONG until=GetTickCount64()+9000;
    Packet p={.op=END_BLE},r;
    do{
        if(!exchange_packet(&p,&r)||r.status==255)return false;
        if(r.state==SGBC_OFF)return true;
        p.op=POLL;Sleep(45);
    }while(GetTickCount64()<until);
    return false;
}
static void run(void){
    if(!open_usb()){reason=1;return;}
    if(!hello()){reason=2;return;}
    if(stopping)return;
    reason=3;
    Packet p={.op=BEGIN_BLE,.stamp=utc()},r={0};
    memcpy(p.fp,pinned_fp,32);
    if(!exchange_packet(&p,&r)||r.op!=BEGIN_BLE||r.status)return;
    ULONGLONG deadline=GetTickCount64()+18000;
    while(!stopping){
        if(r.state==SGBC_RUNNING)state=SGBC_RUNNING;
        else if(r.state!=SGBC_STARTING||GetTickCount64()>deadline)break;
        Job job;
        lock_data();job=pending;SecureZeroMemory(&pending,sizeof pending);unlock_data();
        bool ok=!job.p.op||send_job(&job);SecureZeroMemory(&job,sizeof job);
        if(!ok)return;
        if(stopping)break;
        p=(Packet){.op=POLL};
        if(!exchange_packet(&p,&r))return;
        if(r.state==SGBC_OFF){reason=4;return;}
        if(r.op==MEDIA){if(!download_file(&r))break;}
        else if(!event(&r))break;
        if(r.op==POLL)Sleep(35);
    }
    state=SGBC_STOPPING;
    if(stop_device())reason=4;
    SecureZeroMemory(&r,sizeof r);SecureZeroMemory(&p,sizeof p);
}
static DWORD WINAPI service(LPVOID ctx){
    (void)ctx;run();disconnect();
    lock_data();lost();SecureZeroMemory(&pending,sizeof pending);SecureZeroMemory(ids,sizeof ids);
    media_id=complete=0;state=SGBC_OFF;unlock_data();return 0;
}
static void join(void){
    if(worker){WaitForSingleObject(worker,INFINITE);CloseHandle(worker);worker=NULL;}
}
int sgbc_start(const sgbc_host_t *in,const sgbc_config_t *cfg){
    if(!in||!cfg||state!=SGBC_OFF)return SGBC_BUSY;
    join();
#ifndef BRIDGE_TEST
    if(!secret(L"android.dpapi",pinned_fp)){reason=5;return SGBC_INVALID;}
#endif
    host=*in;stopping=false;state=SGBC_STARTING;reason=0;
    worker=CreateThread(NULL,0,service,NULL,0,NULL);
    if(!worker){state=SGBC_OFF;return SGBC_BUSY;}
    return SGBC_OK;
}
int sgbc_stop(void){stopping=true;return SGBC_OK;}
int sgbc_stats(sgbc_stats_t *s){*s=(sgbc_stats_t){.state=state};return SGBC_OK;}
int sgbc_peers(sgbc_peer_t *out,size_t cap,size_t *n){
    lock_data();*n=count<cap?count:cap;memcpy(out,roster,*n*sizeof *roster);unlock_data();return SGBC_OK;
}
static int post(const uint8_t *fp,const char *s,uint64_t *id){
    size_t n=strlen(s);if(!n||n>(fp?SGBC_PRIVATE_MAX:BLOCK))return SGBC_INVALID;
    lock_data();
    bool ok=!stopping&&state==SGBC_RUNNING&&route&&count&&!pending.p.op&&(!fp||(matches(fp)&&lookup(fp)>=0));
    if(ok){
        Packet *p=&pending.p;p->op=POST;p->epoch=epoch;p->id=*id=++serial_id;p->n=n;
        if(fp){p->kind=1;memcpy(p->fp,fp,32);}
        memcpy(p->data,s,n);
    }
    unlock_data();return ok?SGBC_OK:SGBC_BUSY;
}
int sgbc_send_public(const char *s,uint64_t *id){return post(NULL,s,id);}
int sgbc_send_private(const uint8_t fp[32],const char *s,uint64_t *id){return fp?post(fp,s,id):SGBC_INVALID;}
void file_binding(void){}
void file_cancel(void){stopping=true;}
void file_reap(void){
    lock_data();uint64_t id=complete;bool ok=success;if(id)complete=media_id=0;unlock_data();
    if(id)file_result(id,ok);
}
bool file_submit(const uint8_t *fp,uint64_t id,unsigned k){
    size_t n;const uint8_t *data=borrow(id,k,&n);
    lock_data();bool ok=data&&media&&proof(fp)&&!stopping&&!pending.p.op&&!media_id;
    if(ok){
        media_id=id;Packet *p=&pending.p;p->op=FILE_PUT;p->epoch=epoch;p->id=id;p->kind=k;p->total=n;
        memcpy(p->fp,fp,32);memcpy(pending.content,data,n);
    }
    unlock_data();return ok;
}
static bool yes(void){return true;}
static bool allow(const uint8_t *fp,const uint8_t *key){return key&&matches(fp);}
static bool commit(const uint8_t *fp,const uint8_t *key,uint64_t caps){return false;}
static void unlock(void){if(bitchat_quiescent())bitchat_unlock();}
bool live_init(void){
    Phone p={.unlocked=yes,.service={.utc_ms=utc,.allow_peer=allow},.commit=commit,.store=store,.borrow=borrow,
      .release=release,.cancel=cancel,.pick=pick,.play=play,.request_unlock=unlock};
    return bitchat_open(&p);
}
void live_close(void){
    stop_app(true);join();tick_app();SecureZeroMemory(pinned_fp,32);
}
#include "tests.inc"


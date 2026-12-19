// SPDX-License-Identifier: AGPL-3.0-only
// Only the desktop build links these synthetic phone and transport endpoints.
#include "app.h"
#include "assets.h"
#include <string.h>
#include <time.h>
#include <assert.h>
#include <stdio.h>
extern void play_tone(bool);
static uint64_t serial,clock_ms;
static unsigned time_step;
static bool unlocked=true,online=true,seed;
static sgbc_state_t state;
static sgbc_peer_t contacts[3];
static sgbc_host_t h;
static struct {uint64_t id;unsigned step;int target;unsigned kind;} pending;
static struct {uint64_t id;unsigned kind;} files[40];
static bool yes(void){return unlocked;}
static bool allow(const uint8_t *fp,const uint8_t *key){return unlocked&&fp&&key;}
static bool commit(const uint8_t *fp,const uint8_t *key,uint64_t caps){return allow(fp,key)&&caps==256;}
static uint64_t utc(void){return (uint64_t)time(NULL)*1000;}
static uint64_t store(unsigned k,const uint8_t *p,size_t n){
    if(!((k==PHOTO&&n==sizeof photo&&!memcmp(photo,p,n))||(k==VOICE&&n==sizeof note&&!memcmp(note,p,n))))return 0;
    for(int i=0;i<40;i++)if(!files[i].id){files[i].kind=k;return files[i].id=++serial;}
    return 0;
}
static const uint8_t *borrow(uint64_t id,unsigned k,size_t *n){
    for(int i=0;i<40;i++)if(id&&files[i].id==id&&files[i].kind==k){
        *n=k==PHOTO?sizeof photo:sizeof note;return k==PHOTO?photo:note;
    }
    return NULL;
}
static void release(uint64_t id){for(int i=0;i<40;i++)if(files[i].id==id)files[i].id=0;}
static void cancel(void){play_tone(false);}
static void play(uint64_t id){size_t n;if(borrow(id,VOICE,&n))play_tone(true);}
static void pick(unsigned k){picked(picker_ticket(),k==PHOTO?store(k,photo,sizeof photo):store(k,note,sizeof note),k);}
static void unlock(void){if(bitchat_quiescent()){unlocked=true;bitchat_unlock();}}
void preview_init(void){
    Phone p={.unlocked=yes,.service={.utc_ms=utc,.allow_peer=allow},.commit=commit,.store=store,.borrow=borrow,
      .release=release,.cancel=cancel,.pick=pick,.play=play,.request_unlock=unlock};
    bool opened=bitchat_open(&p);assert(opened);
}
int sgbc_start(const sgbc_host_t *in,const sgbc_config_t *cfg){
    if(!in||!cfg||state!=SGBC_OFF)return SGBC_BUSY;
    h=*in;state=SGBC_STARTING;time_step=0;
    const char *names[]={"Mira","Jonas","Nika"};
    for(int i=0;i<3;i++){contacts[i].fingerprint[31]=i+1;strcpy(contacts[i].nickname,names[i]);}
    online=true;seed=true;return SGBC_OK;
}
int sgbc_stop(void){
    state=SGBC_OFF;erase_bytes(contacts,sizeof contacts);erase_bytes(&pending,sizeof pending);seed=false;return SGBC_OK;
}
int sgbc_stats(sgbc_stats_t *s){*s=(sgbc_stats_t){.state=state};return SGBC_OK;}
int sgbc_peers(sgbc_peer_t *out,size_t cap,size_t *count){
    *count=0;
    for(unsigned i=0;i<3&&*count<cap;i++)if(i||online)out[(*count)++]=contacts[i];
    return 0;
}
static int index_of(const uint8_t *fp){
    for(int i=0;i<3;i++)if(!memcmp(contacts[i].fingerprint,fp,32)&&(i||online))return i;
    return -2;
}
static int schedule(int i,uint64_t id,unsigned kind){
    if(state!=SGBC_RUNNING||pending.id||i< -1)return SGBC_BUSY;
    pending.id=id;pending.step=0;pending.target=i;pending.kind=kind;return 0;
}
int sgbc_send_public(const char *s,uint64_t *id){return !*s?SGBC_INVALID:schedule(-1,*id=++serial,0);}
int sgbc_send_private(const uint8_t fp[32],const char *s,uint64_t *id){return !*s?SGBC_INVALID:schedule(index_of(fp),*id=++serial,0);}
void file_binding(void){}
void file_cancel(void){}
void file_reap(void){}
bool file_submit(const uint8_t *fp,uint64_t id,unsigned k){return !schedule(index_of(fp),id,k);}
static void inject(int i,bool priv,const char *s){
    sgbc_message_t m={.text=s,.text_len=strlen(s),.timestamp_ms=utc(),.is_private=priv};
    memcpy(m.peer_fp,contacts[i].fingerprint,32);h.on_message(&m);
}
static void auth(int i){
    contacts[i].session_active=contacts[i].signing_proof=true;
    capability(contacts[i].fingerprint,contacts[i].fingerprint,256);
}
void preview_toggle(void){
    if(state!=SGBC_RUNNING)return;
    online=!online;contacts[0].session_active=contacts[0].signing_proof=false;
    if(pending.id&&pending.target==0){
        if(pending.kind)file_result(pending.id,false);else h.on_delivery(pending.id,SGBC_FAILED);
        pending.id=0;
    }
}
void simulate(unsigned ms){
    clock_ms+=ms;if(clock_ms<200)return;
    clock_ms=0;
    if(state==SGBC_STARTING&&++time_step>=2)state=SGBC_RUNNING;
    if(state!=SGBC_RUNNING)return;
    if(seed){
        seed=false;auth(0);
        inject(0,false,"Treffpunkt am alten Hafen?");
        inject(1,false,"Ja, direkt am Leuchtturm.");
        inject(0,true,"Kannst du mein Signal empfangen?");
    }
    if(!pending.id)return;
    unsigned t=++pending.step;int i=pending.target;
    if(i>=0&&t==1&&!contacts[i].signing_proof)auth(i);
    if(pending.kind){
        if(t==3)file_result(pending.id,true);
        if(t==7){
            size_t n;const uint8_t *p=borrow(pending.id,pending.kind,&n);
            if(p)receive_file(contacts[i].fingerprint,pending.kind,p,n);
            pending.id=0;
        }
    }else{
        if(t==2)h.on_delivery(pending.id,SGBC_SENT);
        if(i<0){if(t==6){inject(1,false,"Dein Signal kommt hier an.");pending.id=0;}return;}
        if(t==5)h.on_delivery(pending.id,SGBC_DELIVERED);
        if(t==8){h.on_delivery(pending.id,SGBC_READ);inject(i,true,"Empfangen. Die Verbindung steht.");pending.id=0;}
    }
}


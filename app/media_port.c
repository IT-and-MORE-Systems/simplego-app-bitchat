// SPDX-License-Identifier: AGPL-3.0-only
#include "app.h"
#include "binding.h"
#include <string.h>
enum { FREE, POSTED, IN_WORKER, COMPLETE, REJECTED };
static CHAT_RAM struct {
    atomic_uint state;
    uint64_t handle;
    unsigned kind;
    size_t size;
    uint8_t peer[32],data[FILE_LIMIT];
} job;
static bool authorize(void *ctx,const uint8_t *fp,const uint8_t *key){
    (void)ctx;return phone.service.allow_peer(fp,key);
}
static bool commit(void *ctx,const uint8_t *fp,const uint8_t *key,uint64_t caps){
    (void)ctx;return capability(fp,key,caps);
}
static bool load(void *ctx,unsigned type,media_file_t *f){
    (void)ctx;
    if(job.state!=IN_WORKER||job.kind!=type)return false;
    bool photo=type==PHOTO;
    *f=(media_file_t){.name={(const uint8_t*)(photo?"mesh.jpg":"mesh.m4a"),8},
        .mime={(const uint8_t*)(photo?"image/jpeg":"audio/mp4"),photo?10:9},.content={job.data,job.size}};
    return true;
}
// A store without the authenticated sender is always invalid.
static bool unbound(void *ctx,unsigned k,const uint8_t *p,size_t n){
    (void)ctx;(void)k;(void)p;(void)n;return false;
}
void file_binding(void){
    erase_bytes(&pm_binding,sizeof pm_binding);
    pm_binding.io=(pm_host_t){NULL,authorize,commit,load,unbound};
}
bool file_submit(const uint8_t *fp,uint64_t handle,unsigned k){
    if(job.state!=FREE)return false;
    size_t n=0;const uint8_t *p=phone.borrow(handle,k,&n);
    if(!p||!n||n>sizeof job.data)return false;
    job.size=n;job.kind=k;job.handle=handle;
    memcpy(job.peer,fp,32);memcpy(job.data,p,n);job.state=POSTED;
    return true;
}
void file_cancel(void){pm_binding.cancel=1;}
void file_reap(void){
    unsigned s=job.state;
    if(s==FREE)return;
    if(app.state!=SGBC_OFF&&s!=COMPLETE&&s!=REJECTED)return;
    if(app.state!=SGBC_OFF)file_result(job.handle,s==COMPLETE);
    erase_bytes(job.data,sizeof job.data);erase_bytes(job.peer,sizeof job.peer);
    job.handle=job.size=job.kind=0;job.state=FREE;
}
// Called by the serialized Bitchat worker only.
void media_dispatch(bool after){
    if(!after&&job.state==POSTED){
        memcpy(pm_binding.peer,job.peer,32);
        pm_binding.state=1;pm_binding.pending=job.kind;job.state=IN_WORKER;
    }
    if(after&&job.state==IN_WORKER&&pm_binding.state>=4)
        job.state=pm_binding.state==4?COMPLETE:REJECTED;
}

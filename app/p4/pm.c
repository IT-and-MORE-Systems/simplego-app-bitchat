#include "app.h"
// SPDX-License-Identifier: AGPL-3.0-only
#include "pm.h"
#include "bc_crypto.h"
#include "bc_primitives.h"
#include <string.h>

static unsigned kind(const media_file_t *f){
    const uint8_t *b=f->content.data;
    size_t n=f->content.len;
    if(!b||n>PM_LIMIT||!f->mime.data||!f->name.len||f->name.len>128)return 0;
    if(f->mime.len==10 && !memcmp(f->mime.data,"image/jpeg",10) && n>=4 &&
       b[0]==255 && b[1]==216 && b[n-2]==255 && b[n-1]==217)return PM_JPEG;
    if(f->mime.len==9 && !memcmp(f->mime.data,"audio/mp4",9) && n>=16 &&
       !memcmp(b+4,"ftyp",4))return PM_NOTE;
    return 0;
}
bool pm_ready(const bc_direct_t *db,const bc_session_t *p){
    const pm_host_t *h=db->media;
    return h && h->authorized && h->store && h->load && h->commit &&
        p && p->used && p->active<2 && p->generation && p->peer_state &&
        (p->media_caps & PM_BIT) && bc_noise_ready(&p->bank[p->active]) &&
        bc_direct_has_signing_proof(db,p->fingerprint,p->generation) &&
        h->authorized(h->ctx,p->fingerprint,p->signing);
}
void pm_clear(pm_plan_t *t){sodium_memzero(t,sizeof *t);}
bool pm_prepare(bc_direct_t *db,bc_session_t *p,bc_mesh_t *mesh,pm_plan_t *t,
                unsigned type,size_t budget,uint64_t utc,const uint8_t *sk){
    pm_clear(t);
    if(!pm_ready(db,p)||!utc||!sk||!type||type>PM_NOTE||budget<44||budget>512)return false;
    media_file_t f={0};
    pm_host_t *h=db->media;
    bc_noise_t *noise=&p->bank[p->active];
    if(noise->state.transport.next>=1000000000u)return false;
    t->generation=p->generation;
    memcpy(t->hash,noise->hash,32);
    uint8_t *plain=mesh->work.scratch.arena,*cipher=mesh->work.expanded,sig[64],id[32];
    size_t n=0,m=0;
    plain[0]=0x20;
    bool ok=h->load(h->ctx,type,&f)&&kind(&f)==type &&
        media_file_emit(&f,plain+1,BC_FRAME_MAX-115,&n) &&
        pm_ready(db,p)&&t->generation==p->generation&&!sodium_memcmp(t->hash,noise->hash,32)&&
        bc_noise_seal(noise,plain,n+1,cipher,BC_FRAME_MAX,&m);
    sodium_memzero(plain,BC_FRAME_MAX);
    bc_packet_t pkt={.version=1,.type=BC_ENCRYPTED,.ttl=7,.timestamp=utc,
        .sender=db->fingerprint,.recipient=p->fingerprint,.wire_payload=cipher,.wire_len=m};
    ok=ok&&bc_sign(&mesh->work,&pkt,sk,sig);
    pkt.signature=sig;
    ok=ok&&bc_verify(&mesh->work,&pkt,db->signing)&&
        bc_encode(&pkt,false,t->frame,sizeof t->frame,&t->size);
    sodium_memzero(cipher,BC_FRAME_MAX);
    if(ok && t->size>budget)
        ok=bc_random32(id)&&bc_split_init(&mesh->work,t->frame,t->size,id,budget,&t->split)
            &&t->split.count>=2&&t->split.count<=256;
    if(!ok)pm_clear(t);
    return ok;
}
bool pm_next(bc_direct_t *db,bc_session_t *p,bc_mesh_t *mesh,pm_plan_t *t,
             uint8_t *buf,size_t cap,size_t *n){
    *n=0;
    if(!pm_ready(db,p)||!t->size||p->generation!=t->generation||
       sodium_memcmp(t->hash,p->bank[p->active].hash,32))return false;
    if(t->split.count)return bc_split_part(&mesh->work,&t->split,t->index,buf,cap,n);
    if(t->index||cap<t->size)return false;
    memcpy(buf,t->frame,t->size);*n=t->size;return true;
}
bool pm_accept(bc_direct_t *db,bc_session_t *p,const bc_packet_t *outer,const uint8_t *data,size_t n){
    if(!outer->signature||!outer->recipient||outer->type!=BC_ENCRYPTED||
       !pm_ready(db,p)||n<2||(data[0]!=0x20&&data[0]!=9))return false;
    media_file_t f;
    if(!media_file_parse(data+1,n-1,&f))return false;
    unsigned k=kind(&f);
    return k&&receive_file(p->fingerprint,k,f.content.data,f.content.len);
}

// SPDX-License-Identifier: AGPL-3.0-only
#include <pm.h>
#include "assets.h"
#define main reference_main
#define announce(a,b) peer_announce(a,b)
#include "ref.inc"
#undef announce
#undef main
static unsigned received,committed;
static bool reject;
static bool allow(void *c,const uint8_t *fp,const uint8_t *key){
    (void)c;(void)fp;(void)key;return !reject;
}
static bool commit(void *c,const uint8_t *fp,const uint8_t *key,uint64_t caps){
    CHECK(allow(c,fp,key)&&caps==256);++committed;return true;
}
static bool load(void *c,unsigned type,media_file_t *out){
    (void)c;bool j=type==1;
    *out=(media_file_t){.name={(const uint8_t*)"file",4},
      .mime={(const uint8_t*)(j?"image/jpeg":"audio/mp4"),j?10:9},
      .content={j?photo:note,j?sizeof photo:sizeof note}};
    return true;
}
static bool store(void *c,unsigned type,const uint8_t *b,size_t n){
    if(n==4){CHECK(type==PM_JPEG&&!memcmp(b,(uint8_t[]){255,216,255,217},4));return true;}
    media_file_t ref;load(c,type,&ref);
    CHECK(n==ref.content.len&&!memcmp(b,ref.content.data,n));
    ++received;return true;
}
static pm_host_t host={NULL,allow,commit,load,store};
static bc_session_t *find_active(endpoint_t *e){
    for(size_t i=0;i<BC_SESSION_COUNT;i++)if(e->db.slots[i].generation)return &e->db.slots[i];
    return NULL;
}
static void shift(endpoint_t *a,endpoint_t *b,unsigned type,unsigned fault){
    now+=2000;
    bc_session_t *p=find_active(a);
    pm_plan_t *t=calloc(1,sizeof *t);
    CHECK(t&&pm_prepare(&a->db,p,&a->mesh,t,type,budget,utc+now,a->edsk));
    CHECK(t->frame[1]==0x11 && t->split.count>1 && t->split.count<=256);
    uint8_t raw[512];size_t n=0;
    unsigned start=received;
    if(fault==1)t->frame[t->size-1]^=1;
    if(fault==2){
        t->frame[45]^=1;
        bc_decoded_t d;uint8_t sig[64];
        CHECK(bc_decode(&a->mesh.work,t->frame,t->size,&d));
        size_t pos=(size_t)(d.packet.signature-t->frame);
        d.packet.signature=NULL;CHECK(bc_sign(&a->mesh.work,&d.packet,a->edsk,sig));
        memcpy(t->frame+pos,sig,64);
    }
    for(size_t i=t->split.count;i-->0;){
        t->index=i;
        CHECK(pm_next(&a->db,p,&a->mesh,t,raw,budget,&n));
        if(fault==3&&!i)break;
        bc_direct_result_t r=hop(b,raw,n);
        CHECK(r==(i?BC_DIRECT_PART:fault?BC_DIRECT_DROP:BC_DIRECT_MEDIA));
        if(i||!fault)CHECK(hop(b,raw,n)==BC_DIRECT_REPEAT);
    }
    if(fault==3){
        now+=BC_FRAG_TIMEOUT_MS;
        CHECK(bc_frag_expire(&b->mesh.fragments,now)==1);
    }
    CHECK(received==start+!fault);
    pm_clear(t);CHECK(zeroed(t,sizeof *t));
    CHECK(!pm_next(&a->db,p,&a->mesh,t,raw,budget,&n));free(t);
}
static void boundaries(void){
    uint8_t data[256],raw[520],id='a';size_t written;
    for(size_t n=254;n<=256;n++){
        memset(data,'a',n);data[n-2]=0xc3;data[n-1]=0xbc;
        bc_private_t item={.type=BC_PRIVATE_MESSAGE,.message_id={&id,1},.text={data,n}},v;
        CHECK(bc_private_encode(&item,raw,sizeof raw,&written)==(n<=255));
        if(n<=255){
            CHECK(bc_private_decode(raw,written,&v)&&v.text.len==n&&!memcmp(v.text.data,data,n));
            raw[written-1]=0xc3;CHECK(!bc_private_decode(raw,written,&v));
        }else CHECK(!written);
    }
}
static void proof_controls(endpoint_t *a,endpoint_t *b){
    bc_session_t *p=find_active(a);
    uint8_t plain[64],sealed[96];size_t n,k;
    for(unsigned i=0;i<2;i++){
        bc_private_t state={.type=0x21,.capabilities=i?0:PM_BIT,
            .signing_public_key={a->db.signing,32}};
        CHECK(bc_private_encode(&state,plain,sizeof plain,&n));
        if(!i)CHECK(!memcmp(plain,(uint8_t[]){0x21,1,1,2,0,1,2,32},8));
        CHECK(bc_noise_seal(&p->bank[p->active],plain,n,sealed,sizeof sealed,&k));
        bc_packet_t packet={.version=1,.type=0x11,.ttl=7,.timestamp=utc+now,
            .sender=a->db.fingerprint,.recipient=b->db.fingerprint,.wire_payload=sealed,.wire_len=k};
        uint8_t raw[512];size_t z;
        CHECK(bc_encode(&packet,false,raw,sizeof raw,&z));
        CHECK(hop(b,raw,z)==(i?BC_DIRECT_DROP:BC_DIRECT_STATE));
        CHECK(!b->event.proof.len&&pm_ready(&b->db,find_active(b)));
    }
}
static void compatibility(endpoint_t *a,endpoint_t *b){
    uint8_t plain[300],cipher[340],raw[512],sig[64],tiny[]={255,216,255,217};
    media_file_t f;
    load(NULL,PM_JPEG,&f);
    f.content=(bc_payload_view_t){tiny,sizeof tiny};
    size_t n,len,z;
    CHECK(media_file_emit(&f,plain+1,sizeof plain-1,&n));
    bc_session_t *p=find_active(a);
    for(unsigned i=0;i<4;i++){
        plain[0]=i==0?0x20:i==1?0x22:9;
        CHECK(bc_noise_seal(&p->bank[p->active],plain,n+1,cipher,sizeof cipher,&len));
        bc_packet_t packet={.version=1,.type=0x11,.ttl=7,.timestamp=utc+now,
            .sender=a->db.fingerprint,.recipient=b->db.fingerprint,.wire_payload=cipher,.wire_len=len};
        if(i){CHECK(bc_sign(&a->mesh.work,&packet,a->edsk,sig));packet.signature=sig;}
        CHECK(bc_encode(&packet,false,raw,sizeof raw,&z));
        reject=i==2;
        CHECK(hop(b,raw,z)==(i==3?BC_DIRECT_MEDIA:BC_DIRECT_DROP));
        if(i==3)CHECK(hop(b,raw,z)==BC_DIRECT_DROP);
    }
}
#include "worker.inc"
int main(void){
    CHECK(sodium_init()>=0);boundaries();
    now=100;budget=512;
    endpoint_t *a=create(true),*b=create(false);
    a->db.media=b->db.media=&host;
    peer_announce(a,b);peer_announce(b,a);establish(a,b);
    proof_controls(a,b);
    CHECK(committed==2);
    for(unsigned t=1;t<=2;t++){shift(a,b,t,0);shift(b,a,t,0);}
    for(unsigned f=1;f<=3;f++)shift(a,b,1,f);
    pm_plan_t *q=calloc(1,sizeof *q);
    CHECK(q);
    bc_session_t *p=find_active(a);
    p->media_caps=0;CHECK(!pm_ready(&a->db,p));p->media_caps=256;
    reject=true;CHECK(!pm_ready(&a->db,p));reject=false;
    CHECK(!pm_prepare(&a->db,p,&a->mesh,q,2,44,utc+now,a->edsk));
    CHECK(zeroed(q,sizeof *q));
    CHECK(pm_prepare(&a->db,p,&a->mesh,q,2,512,utc+now,a->edsk));
    uint64_t gen=p->generation;
    establish(a,b);
    CHECK(p->generation!=gen&&committed==4);
    uint8_t raw[512];size_t n=0;
    CHECK(!pm_next(&a->db,p,&a->mesh,q,raw,512,&n));
    pm_clear(q);free(q);
    bc_direct_forget(&a->db,b->db.fingerprint);
    bc_direct_forget(&b->db,a->db.fingerprint);
    CHECK(!pm_ready(&a->db,p));
    establish(a,b);CHECK(committed==6);
    shift(b,a,2,0);
    compatibility(a,b);
    exercise_worker(a,b);
    destroy(a);destroy(b);
    printf("PASS checks=%lu delivered=%u commits=%u boundaries=254/255/256\n",checks,received,committed);
}

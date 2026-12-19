// Included in the T-Deck console translation unit. All media and event storage is volatile.
#include "protocol.h"
#include "binding.h"
#include "esp_random.h"
#include "bridge_key.h"
enum { EMPTY, WRITING, AVAILABLE, SENDING, SENT_OK, SEND_ERROR };
typedef struct {
    atomic_uint phase;
    uint32_t size,pos,epoch;
    uint64_t id;
    uint8_t peer[32],kind,bytes[FILE_CAP];
} Transfer;
typedef struct {
    Packet q[12],request,response;
    atomic_uint put,get;
    atomic_bool overflow;
    atomic_uint epoch;
    Transfer rx,tx;
    uint8_t pin[32],cookie[16],binary[SEALED];
    char line[HEX_CAP];
    uint32_t seq;
    int64_t last;
    bool session,started;
} Console;
_Static_assert(sizeof(Console)<=56000,"USB memory cap");
static Console *u;
void bridge_link(uint32_t generation){u->epoch=generation;}
static psa_key_id_t key_id;
static Packet *event_slot(unsigned op){
    unsigned w=u->put;
    if(w-u->get>=12){u->overflow=true;return NULL;}
    Packet *e=&u->q[w%12];memset(e,0,sizeof *e);e->op=op;e->epoch=u->epoch;return e;
}
static bool pinned(const uint8_t *fp,const uint8_t *signing){
    return signing&&!sodium_memcmp(fp,u->pin,32);
}
static void peer_event(const sgbc_peer_t *peer,sgbc_peer_event_t event){
    Packet *e=event_slot(PEER);if(!e)return;
    memcpy(e->fp,peer->fingerprint,32);
    e->kind=event;e->status=peer->session_active|(peer->signing_proof<<1);
    e->n=strnlen(peer->nickname,SGBC_NICK_MAX);
    memcpy(e->data,peer->nickname,e->n);u->put++;
}
static void delivery_event(uint64_t id,sgbc_delivery_t result){
    Packet *e=event_slot(DELIVERY);if(!e)return;
    e->id=id;e->kind=result;u->put++;
}
static void message_event(const sgbc_message_t *m){
    if(!m->text_len||m->text_len>BLOCK||(m->is_private&&sodium_memcmp(m->peer_fp,u->pin,32)))return;
    Packet *e=event_slot(MESSAGE);if(!e)return;
    e->kind=m->is_private;e->stamp=m->timestamp_ms;memcpy(e->fp,m->peer_fp,32);
    e->n=m->text_len;memcpy(e->data,m->text,e->n);u->put++;
}
static bool authorize_media(void *ctx,const uint8_t *fp,const uint8_t *key){
    (void)ctx;return pinned(fp,key);
}
static bool commit_media(void *ctx,const uint8_t *fp,const uint8_t *key,uint64_t bits){
    if(!authorize_media(ctx,fp,key))return false;
    pm_binding.proved=!!(bits&PM_BIT);
    return true;
}
static bool media_load(void *ctx,unsigned k,media_file_t *out){
    (void)ctx;Transfer *t=&u->tx;
    if(t->phase!=SENDING||t->kind!=k)return false;
    bool jpg=k==1;
    *out=(media_file_t){.name={(const uint8_t*)(jpg?"mesh.jpg":"mesh.m4a"),8},
        .mime={(const uint8_t*)(jpg?"image/jpeg":"audio/mp4"),jpg?10:9},.content={t->bytes,t->size}};
    return true;
}
static bool media_store(void *ctx,unsigned k,const uint8_t *p,size_t n){
    (void)ctx;Transfer *t=&u->rx;
    if(!p||!n||n>FILE_CAP||t->phase!=EMPTY)return false;
    memcpy(t->bytes,p,n);t->size=n;t->kind=k;t->pos=0;t->epoch=u->epoch;t->phase=AVAILABLE;return true;
}
void bridge_pump(bool after){
    Transfer *t=&u->tx;
    if(!after&&t->phase==AVAILABLE){
        if(!pm_binding.proved||!u->epoch||u->epoch!=t->epoch){t->phase=SEND_ERROR;return;}
        memcpy(pm_binding.peer,t->peer,32);
        pm_binding.state=1;pm_binding.pending=t->kind;t->phase=SENDING;
    }
    if(after&&t->phase==SENDING&&pm_binding.state>=4)t->phase=pm_binding.state==4?SENT_OK:SEND_ERROR;
}
static void release_transfer(Transfer *t){
    sodium_memzero(t->bytes,sizeof t->bytes);sodium_memzero(t->peer,32);
    t->id=t->size=t->pos=t->kind=0;t->phase=EMPTY;
}
static void next_event(Packet *r){
    Transfer *t=&u->tx;
    if(t->phase==SENT_OK||t->phase==SEND_ERROR){
        r->op=SUBMITTED;r->kind=t->phase==SENT_OK;r->id=t->id;release_transfer(t);return;
    }
    while(u->get!=u->put){
        Packet *e=&u->q[u->get%12];*r=*e;
        sodium_memzero(e,sizeof *e);u->get++;
        if(r->epoch==u->epoch||r->op==DELIVERY)return;
        sodium_memzero(r,sizeof *r);r->op=POLL;
    }
    if(u->rx.phase==AVAILABLE){
        if(u->rx.epoch!=u->epoch){release_transfer(&u->rx);return;}
        r->op=MEDIA;r->kind=u->rx.kind;r->total=u->rx.size;memcpy(r->fp,u->pin,32);
    }
}
static bool upload(Packet *p){
    Transfer *t=&u->tx;
    if(sodium_memcmp(p->fp,u->pin,32)||!p->id||!pm_binding.proved)return false;
    if(t->phase==EMPTY){
        if(!chunk(p,0,p->total))return false;
        t->phase=WRITING;t->epoch=p->epoch;t->id=p->id;t->size=p->total;t->kind=p->kind;memcpy(t->peer,p->fp,32);
    }
    if(t->phase!=WRITING||p->epoch!=t->epoch||p->kind!=t->kind||p->id!=t->id||!chunk(p,t->pos,t->size))return false;
    memcpy(t->bytes+t->pos,p->data,p->n);t->pos+=p->n;
    if(t->pos==t->size)t->phase=AVAILABLE;
    return true;
}
static bool download(Packet *p,Packet *r){
    Transfer *t=&u->rx;
    if(t->phase!=AVAILABLE||p->offset!=t->pos||p->total!=t->size||p->kind!=t->kind)return false;
    r->kind=t->kind;r->total=t->size;r->offset=t->pos;r->n=t->size-t->pos;
    if(r->n>BLOCK)r->n=BLOCK;
    memcpy(r->fp,u->pin,32);memcpy(r->data,t->bytes+t->pos,r->n);t->pos+=r->n;
    if(t->pos==t->size)release_transfer(t);
    return true;
}

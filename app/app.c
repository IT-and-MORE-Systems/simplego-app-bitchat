// SPDX-License-Identifier: AGPL-3.0-only
#include "app.h"
#include <stdatomic.h>
#include <string.h>
#include <stdio.h>
CHAT_RAM App app;
Phone phone;
static sgbc_host_t host;
static sgbc_config_t config={.nickname="SimpleGo",.priority=4,.power=SGBC_POWER_BALANCED};
static atomic_bool enabled,overflow;

static uint64_t ticket,active;
static unsigned picking;
static CHAT_RAM sgbc_peer_t snapshot[CONTACT_MAX];
enum { IN, ACK, CAPS };
typedef struct {int op;Message msg;} Event;
static CHAT_RAM Event queue[16];

void erase_bytes(void *ptr,size_t n){volatile uint8_t *b=ptr;while(n--)*b++=0;}
static bool same(const void *a,const void *b){return memcmp(a,b,32)==0;}
void notice(const char *s){snprintf(app.notice,sizeof app.notice,"%s",s);app.dirty=true;}
static void drop(Message *m){
    if(m->handle)phone.release(m->handle);
    erase_bytes(m,sizeof *m);
}
#include "events.inc"
void bind_phone(const Phone *p){
    if(app.state!=SGBC_OFF||enabled)return;
    app.target=-1;phone=*p;host=p->service;
    host.on_peer=peer_event;host.on_message=incoming;host.on_delivery=status;host.on_state=state_event;
    app.locked=!phone.unlocked||!phone.unlocked();app.dirty=true;
}
static void cancel_pick(void){active=0;picking=0;phone.cancel();}
static void clear_all(void){
    enabled=false;
    ui_clear();
    cancel_pick();
    file_cancel();
    for(unsigned i=0;i<app.count;i++)drop(&app.rows[i]);
    discard_queue();
    erase_bytes(snapshot,sizeof snapshot);
    bool locked=app.locked;sgbc_state_t s=app.state;
    erase_bytes(&app,sizeof app);app.state=s;app.locked=locked;app.target=-1;app.dirty=true;
}
bool start_app(void){
    if(app.state!=SGBC_OFF||app.locked||!phone.unlocked||!phone.unlocked()||
       !host.allow_peer||!phone.commit||!phone.store||!phone.borrow||!phone.release||
       !phone.cancel||!phone.pick||!phone.play||!host.utc_ms||!host.utc_ms())return false;
    file_binding();enabled=true;
    if(sgbc_start(&host,&config)!=SGBC_OK){enabled=false;clear_all();notice("Start abgelehnt");return false;}
    app.state=SGBC_STARTING;notice("");return true;
}
void stop_app(bool lock){
    app.locked|=lock;
    if(app.state!=SGBC_OFF){app.state=SGBC_STOPPING;enabled=false;sgbc_stop();}
    clear_all();
}
static int find(const uint8_t *fp){
    for(int i=0;i<CONTACT_MAX;i++)if(app.people[i].used&&same(fp,app.people[i].peer.fingerprint))return i;
    return -1;
}
const char *name_of(const uint8_t *fp){int i=find(fp);return i<0?"Mesh":app.people[i].peer.nickname;}
static void refresh(void){
    size_t n=0;bool live[CONTACT_MAX]={0};
    if(sgbc_peers(snapshot,CONTACT_MAX,&n)!=SGBC_OK)n=0;
    for(size_t j=0;j<n;j++){
        sgbc_peer_t *p=snapshot+j;int i=find(p->fingerprint);
        if(i<0){for(i=0;i<CONTACT_MAX&&app.people[i].used;i++);if(i==CONTACT_MAX){notice("Kontaktlimit erreicht");break;}}
        Contact *c=app.people+i;live[i]=true;
#ifdef LIVE
        if(!c->online&&app.target==i&&!strcmp(app.notice,"Verbindung getrennt"))notice("");
#endif
        if(!c->online||memcmp(&c->peer,p,sizeof *p))app.dirty=true;
        c->used=true;c->online=true;c->peer=*p;c->peer.nickname[SGBC_NICK_MAX]=0;
        if(!p->session_active||!p->signing_proof)c->media=false;
#ifdef LIVE
        bool allowed=live_media_allowed(p->fingerprint);
        if(c->media!=allowed){c->media=allowed;app.dirty=true;}
#endif
    }
    for(int i=0;i<CONTACT_MAX;i++)if(!live[i]&&app.people[i].online){
        Contact *c=app.people+i;c->online=c->media=c->peer.signing_proof=c->peer.session_active=false;
        if(app.target==i){cancel_pick();app.page=CHAT;notice("Verbindung getrennt");}
        app.dirty=true;
    }
}
static Message *append(void){
    if(app.count==HISTORY){
        if(app.viewing&&app.viewing==app.rows[0].handle){ui_clear();app.viewing=0;app.page=CHAT;}
        drop(app.rows);memmove(app.rows,app.rows+1,(HISTORY-1)*sizeof(Message));app.count--;
    }
    Message *m=app.rows+app.count++;erase_bytes(m,sizeof *m);app.dirty=true;return m;
}
static void process(Event *e){
    Message *m=&e->msg;
    int i=find(m->fp);
    if(e->op==CAPS){
        if(i>=0){Contact *c=app.people+i;c->media=m->type&&c->online&&c->peer.signing_proof&&c->peer.session_active;app.dirty=true;}
    }else if(e->op==IN){
        if(m->priv&&(i<0||!app.people[i].online||!app.people[i].peer.session_active||!app.people[i].peer.signing_proof)){
            drop(m);return;
        }
        *append()=*m;
        if(app.page!=CHAT||app.target!=(m->priv?i:-1)){
            if(m->priv)app.people[i].unread++;else app.public_unread++;
        }
    }else for(unsigned j=0;j<app.count;j++){
        Message *r=app.rows+j;
        if(!r->mine||r->type!=TEXT||m->id!=r->id)continue;
        if(!r->priv&&(m->delivery==SGBC_DELIVERED||m->delivery==SGBC_READ))break;
        if(r->delivery<SGBC_DELIVERED&&m->delivery>r->delivery)r->delivery=m->delivery;
        else if(r->delivery==SGBC_DELIVERED&&m->delivery==SGBC_READ)r->delivery=SGBC_READ;
        app.dirty=true;break;
    }
}
void tick_app(void){
    if(!app.locked&&!phone.unlocked())stop_app(true);
    if(app.state==SGBC_OFF)return;
    sgbc_stats_t st={0};
    if(sgbc_stats(&st)!=SGBC_OK){if(enabled)stop_app(false);return;}
    if(st.state==SGBC_OFF){
        if(enabled)clear_all();
        app.state=SGBC_OFF;discard_queue();file_reap();app.dirty=true;return;
    }
    if(!enabled)return;
    if(st.state==SGBC_ERROR||st.state==SGBC_BLOCKED_MEMORY||st.state==SGBC_STOPPING||overflow){
        stop_app(false);notice("Dienst angehalten");return;
    }
    if(app.state!=st.state){app.state=st.state;app.dirty=true;}
    if(st.state!=SGBC_RUNNING)return;
    // Events arriving after the snapshot must wait for the next peer refresh.
    unsigned end=produced;
    refresh();file_reap();
    for(int j=0;j<16&&consumed!=end;j++){process(&queue[consumed%16]);remove_event();}
}
void home(void){ui_clear();cancel_pick();app.page=HOME;app.viewing=0;app.target=-1;notice("");}
void open_chat(int i){
    if(!enabled||app.state!=SGBC_RUNNING||i< -1||i>=CONTACT_MAX||(i>=0&&!app.people[i].used))return;
    if(i!=app.target)ui_clear();
    cancel_pick();app.target=i;app.page=CHAT;app.viewing=0;
    if(i<0)app.public_unread=0;else app.people[i].unread=0;
    notice("");
}
static bool ready(void){return enabled&&app.state==SGBC_RUNNING&&!app.locked&&phone.unlocked()&&
    (app.target<0||app.people[app.target].online);}
bool media_ready(void){
    if(!ready()||app.target<0)return false;
    Contact *c=app.people+app.target;
    return c->media&&c->peer.session_active&&c->peer.signing_proof;
}
bool send_text(const char *s){
    if(!ready()||app.page!=CHAT||!s)return false;
    size_t n=strlen(s);bool priv=app.target>=0;
    if(!n||strspn(s," \r\n\t")==n||n>(priv?SGBC_PRIVATE_MAX:SGBC_PUBLIC_MAX)){notice("Text oder Länge prüfen");return false;}
    uint64_t id;const uint8_t *fp=priv?app.people[app.target].peer.fingerprint:NULL;
    int rc=priv?sgbc_send_private(fp,s,&id):sgbc_send_public(s,&id);
    if(rc){notice("Senden abgelehnt");return false;}
    Message *m=append();m->mine=true;m->priv=priv;m->id=id;m->stamp=host.utc_ms();
    if(priv)memcpy(m->fp,fp,32);
    memcpy(m->text,s,n+1);notice("");return true;
}
bool send_attachment(uint64_t h,unsigned kind){
    if(!h)return false;
    size_t n=0;const uint8_t *p=NULL;
    if(media_ready()&&(kind==PHOTO||kind==VOICE))p=phone.borrow(h,kind,&n);
    if(!p||n>FILE_LIMIT||n<4||(kind==PHOTO?(p[0]!=255||p[1]!=216||p[n-2]!=255||p[n-1]!=217):
       (n<16||memcmp(p+4,"ftyp",4)))||!file_submit(app.people[app.target].peer.fingerprint,h,kind)){
        phone.release(h);notice("Medium abgelehnt oder zu groß");return false;
    }
    Message *m=append();m->mine=m->priv=true;m->type=kind;m->handle=h;m->stamp=host.utc_ms();
    memcpy(m->fp,app.people[app.target].peer.fingerprint,32);app.page=CHAT;notice("");return true;
}
uint64_t picker_ticket(void){return active;}
void request_pick(unsigned kind){
    if(!media_ready()||active)return;
    picking=kind;active=++ticket;phone.pick(kind);
}
void picked(uint64_t id,uint64_t h,unsigned kind){
    if(!id||id!=active||kind!=picking){if(h)phone.release(h);return;}
    active=0;picking=0;if(h)send_attachment(h,kind);
}



// SPDX-License-Identifier: AGPL-3.0-only
// Build two genuine endpoints in memory. Radio submission is captured by the existing fake driver.
#include "app.h"

#include "lab.inc"
#undef main
void media_dispatch(bool);
static sgbc_host_t owner;
static sgbc_peer_t contacts[2];
static unsigned running,released,stored;
static bool unlocked=true;
static uint64_t test_clock(void){return utc+now;}
static bool is_open(void){return unlocked;}
static bool accept_pin(const uint8_t *fp,const uint8_t *key){return fp&&key&&unlocked;}
static bool pin_cap(const uint8_t *fp,const uint8_t *key,uint64_t caps){return accept_pin(fp,key)&&caps==256;}
static uint64_t import_file(unsigned k,const uint8_t *p,size_t n){
    CHECK(k==PHOTO||k==VOICE);
    CHECK(store(NULL,k,p,n));return ++stored;
}
static const uint8_t *view_file(uint64_t h,unsigned k,size_t *n){
    CHECK(h>0);media_file_t ref;CHECK(load(NULL,k,&ref));*n=ref.content.len;return ref.content.data;
}
static void release_file(uint64_t h){CHECK(h);released++;}
void ui_clear(void){}
static void nothing(void){}
static void ignore_pick(unsigned k){(void)k;}
static void ignore_play(uint64_t h){(void)h;}
int sgbc_start(const sgbc_host_t *in,const sgbc_config_t *cfg){CHECK(!cfg->relay);owner=*in;running=1;return 0;}
int sgbc_stop(void){running=0;return 0;}
int sgbc_stats(sgbc_stats_t *out){out->state=running?SGBC_RUNNING:SGBC_OFF;return 0;}
int sgbc_peers(sgbc_peer_t *out,size_t cap,size_t *count){CHECK(cap>=2);memcpy(out,contacts,sizeof contacts);*count=2;return 0;}
int sgbc_send_public(const char *s,uint64_t *id){CHECK(*s);*id=11;return 0;}
int sgbc_send_private(const uint8_t fp[32],const char *s,uint64_t *id){CHECK(*s&&!memcmp(fp,contacts[0].fingerprint,32));*id=12;return 0;}
int main(void){
    CHECK(sodium_init()>=0);now=100;budget=512;
    Phone ph={.service={.utc_ms=test_clock,.allow_peer=accept_pin},.unlocked=is_open,.commit=pin_cap,
        .store=import_file,.borrow=view_file,.release=release_file,.cancel=nothing,.pick=ignore_pick,.play=ignore_play};
    bind_phone(&ph);CHECK(start_app());
    endpoint_t *a=create(true),*b=create(false);
    a->db.media=&pm_binding.io;b->db.media=&host;
    peer_announce(a,b);peer_announce(b,a);
    memcpy(contacts[0].fingerprint,b->db.fingerprint,32);
    memcpy(contacts[1].fingerprint,a->db.fingerprint,32);
    strcpy(contacts[0].nickname,"same");strcpy(contacts[1].nickname,"same");
    tick_app();open_chat(0);CHECK(!media_ready());
    establish(a,b);
    for(int i=0;i<2;i++)contacts[i].session_active=contacts[i].signing_proof=true;
    tick_app();CHECK(media_ready());
    CHECK(send_text("ok"));owner.on_delivery(12,SGBC_READ);owner.on_delivery(12,SGBC_SENT);
    tick_app();CHECK(app.rows[0].delivery==SGBC_READ);
    open_chat(-1);CHECK(send_text("mesh"));
    owner.on_delivery(11,SGBC_SENT);owner.on_delivery(11,SGBC_READ);
    tick_app();CHECK(app.rows[1].delivery==SGBC_SENT);
    open_chat(0);
    for(unsigned k=1;k<=2;k++){
        shift(b,a,k,0);tick_app();
        Message *r=&app.rows[app.count-1];
        CHECK(r->type==(int)k&&r->priv&&!r->mine&&!memcmp(r->fp,b->db.fingerprint,32));
    }
    shift(b,a,PHOTO,1);shift(b,a,PHOTO,2);CHECK(stored==2);
    bc_run_t *s=calloc(1,sizeof *s);CHECK(s);tx_fixture(s);
    s->links=s->writable=1;s->view.link[0].budget=512;s->now=now;s->utc=utc+now;
    *s->db=a->db;s->mesh=a->mesh;
    sodium_memzero(&a->db,sizeof a->db);sodium_memzero(&a->mesh,sizeof a->mesh);
    memcpy(test_key,a->edsk,64);
    for(unsigned k=1;k<=2;k++){
        CHECK(send_attachment(++stored,k));unsigned ix=app.count-1;
        CHECK(!send_attachment(++stored,k));
        for(unsigned j=0;j<64;j++){
            now=s->now+=25;unsigned before=test_state.calls;
            media_dispatch(false);media_pump(s);media_dispatch(true);
            CHECK(test_state.calls>before);
            CHECK(hop(b,test_state.last,test_state.len)==(s->media.kind?BC_DIRECT_PART:BC_DIRECT_MEDIA));
            if(!s->media.kind)break;
        }
        tick_app();CHECK(app.rows[ix].delivery==SGBC_SENT&&app.rows[ix].mine);
        CHECK(app.people[1].unread==k);
    }
    request_pick(VOICE);uint64_t t=picker_ticket();CHECK(t);
    home();picked(t,++stored,VOICE);
    unlocked=false;tick_app();tick_app();
    CHECK(app.locked&&app.state==SGBC_OFF&&zeroed(app.rows,sizeof app.rows)&&stored==released);
    owner.on_message(&(sgbc_message_t){.text="late",.text_len=4});CHECK(!app.count);
    unlocked=true;bind_phone(&ph);CHECK(start_app());tick_app();open_chat(0);
    CHECK(!media_ready());CHECK(!send_attachment(++stored,VOICE));
    for(unsigned i=0;i<17;i++)owner.on_message(&(sgbc_message_t){.text="queue",.text_len=5});
    tick_app();tick_app();
    CHECK(app.state==SGBC_OFF&&stored==released&&zeroed(app.rows,sizeof app.rows));
    CHECK(start_app());tick_app();open_chat(0);
    CHECK(!send_text("  "));char line[257];memset(line,'x',sizeof line);
    line[254]=0xc3;line[255]=0xbc;line[256]=0;CHECK(!send_text(line));
    line[253]=0xc3;line[254]=0xbc;line[255]=0;CHECK(send_text(line));
    for(unsigned i=0;i<40;i++){owner.on_message(&(sgbc_message_t){.text="queue",.text_len=5});tick_app();}
    CHECK(app.count==HISTORY);stop_app(true);tick_app();CHECK(!app.count);
    sodium_memzero(test_key,sizeof test_key);tx_done(s);free(s);destroy(a);destroy(b);
    printf("PASS application integration checks=%lu handles_released=%u\n",checks,released);
}



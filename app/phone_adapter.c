// SPDX-License-Identifier: AGPL-3.0-only
// Adapter to the existing compiled-in Phone page stack. Service ownership stays with the Phone.
#include "app.h"
#include "ui_nav.h"


static lv_timer_t *timer;
static ui_page_t *mounted;
static void poll(lv_timer_t *t){
    (void)t;
    if(mounted&&ui_nav_top()==mounted&&!ui_nav_busy())ui_tick();
    else tick_app();
    if(!mounted&&app.state==SGBC_OFF){lv_timer_delete(timer);timer=NULL;}
}
static void build_page(ui_page_t *page){
    mounted=page;ui_mount(page->root);render();
    if(!timer)timer=lv_timer_create(poll,120,NULL);
}
static void destroy_page(ui_page_t *page){
    if(mounted!=page)return;
    stop_app(true);ui_mount(NULL);mounted=NULL;
}
static bool page_back(ui_page_t *page){
    (void)page;
    if(app.page==HOME)return false;
    if(app.page==CHAT){home();}
    else open_chat(app.target);
    return true;
}
static const ui_page_def_t definition={.name=BC_APP_ID,.build=build_page,.destroy=destroy_page,
    .go=UI_GO_OFF,.back=page_back};
bool bitchat_open(const Phone *owner){
    if(!owner||!owner->unlocked||!owner->cancel||!owner->request_unlock||!owner->unlocked()||
       mounted||timer||app.state!=SGBC_OFF||ui_nav_busy())return false;
    bind_phone(owner);
    return ui_nav_push(&definition,0,UI_TR_PUSH)!=NULL;
}
void bitchat_lock(void){if(mounted)stop_app(true);}
bool bitchat_unlock(void){
    if(!mounted||app.state!=SGBC_OFF||!phone.unlocked())return false;
    app.locked=false;app.dirty=true;return true;
}
bool bitchat_quiescent(void){return app.state==SGBC_OFF;}
uint64_t bitchat_picker_ticket(void){return picker_ticket();}
void bitchat_picked(uint64_t t,uint64_t h,unsigned kind){picked(t,h,kind);}



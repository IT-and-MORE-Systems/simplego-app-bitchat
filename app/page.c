// SPDX-License-Identifier: AGPL-3.0-only
#include "app.h"
#include "lvgl.h"
#include "theme/ui_tokens.h"
#include "fonts/ui_fonts.h"
#include <stdio.h>
#include <string.h>
#define BG UI_C_BACKGROUND
#define TILE UI_C_SURFACE
#define FG UI_C_TEXT
#define MUTED UI_C_TEXT_SECONDARY
#define GOLD UI_C_GOLD
#define DISC UI_C_DISC
#define C(x) lv_color_hex(x)
#define small (&ui_font_inter_400_12)
#define sub (&ui_font_inter_400_14)
#define body (&ui_font_inter_400_16)
#define bold (&ui_font_inter_600_16)
#define title (&ui_font_sg_600_24)
#define display (&ui_font_sg_600_30)
static lv_obj_t *root,*draft,*list,*kb;
static lv_image_dsc_t image;
#include "jpeg.inc"
static bool typing;
static char saved[1025];
enum { START=1,STOP,LOCK,UNLOCK,BACK,MESH,SEND,PLUS,PHOTO_PICK,VOICE_PICK,CLOSE,FOCUS,PEER=100,ITEM=200 };
static void action(lv_event_t *ev);
static void scrub_label(lv_event_t *ev){
    char *text=lv_label_get_text(lv_event_get_target(ev));
    if(text&&*text)erase_bytes(text,strlen(text));
}
static lv_obj_t *box(lv_obj_t *p,int x,int y,int w,int h,int radius,uint32_t color){
    lv_obj_t *o=lv_obj_create(p);
    lv_obj_remove_style_all(o);lv_obj_set_pos(o,x,y);lv_obj_set_size(o,w,h);
    lv_obj_set_style_bg_color(o,C(color),0);lv_obj_set_style_bg_opa(o,255,0);
    lv_obj_set_style_radius(o,radius,0);lv_obj_remove_flag(o,LV_OBJ_FLAG_SCROLLABLE|LV_OBJ_FLAG_CLICKABLE);
    return o;
}
static lv_obj_t *label(lv_obj_t *p,int x,int y,int w,const lv_font_t *font,uint32_t color,const char *s){
    lv_obj_t *l=lv_label_create(p);lv_obj_set_pos(l,x,y);lv_obj_set_width(l,w);
    lv_obj_set_style_text_font(l,font,0);lv_obj_set_style_text_color(l,C(color),0);
    lv_label_set_long_mode(l,LV_LABEL_LONG_DOT);lv_obj_set_height(l,font->line_height);
    lv_label_set_text(l,s);
    lv_obj_add_event_cb(l,scrub_label,LV_EVENT_DELETE,NULL);return l;
}
static void clickable(lv_obj_t *o,int id){
    lv_obj_add_flag(o,LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_style_bg_color(o,C(UI_C_ROUTE_LINE),LV_STATE_PRESSED);
    lv_obj_add_event_cb(o,action,LV_EVENT_CLICKED,(void*)(intptr_t)id);
}
static lv_obj_t *button(lv_obj_t *p,int x,int y,int w,int h,const char *s,int id,bool gold){
    lv_obj_t *o=box(p,x,y,w,h,h/2,gold?GOLD:TILE);clickable(o,id);
    lv_obj_t *l=label(o,0,0,w,bold,gold?BG:FG,s);
    lv_obj_set_style_text_align(l,LV_TEXT_ALIGN_CENTER,0);lv_obj_center(l);return o;
}
static void clear_draft(void){
    if(draft){
        char *t=(char*)lv_textarea_get_text(draft);
        if(t&&*t)erase_bytes(t,strlen(t));
        lv_textarea_set_text(draft,"");
    }
    erase_bytes(saved,sizeof saved);typing=false;
}
void ui_clear(void){
    clear_draft();
    if(root)lv_obj_clean(root);
    draft=list=kb=NULL;
    forget_image();
}
void ui_mount(void *obj){root=obj;app.dirty=true;}
static void action(lv_event_t *ev){
    int id=(int)(intptr_t)lv_event_get_user_data(ev);
    if(id==LOCK){stop_app(true);return;}
    if(app.locked){if(id==UNLOCK&&phone.request_unlock)phone.request_unlock();return;}
    switch(id){
    case START:start_app();break;
    case STOP:stop_app(false);break;
    case BACK:clear_draft();home();break;
    case MESH:open_chat(-1);break;
    case SEND:if(draft&&send_text(lv_textarea_get_text(draft)))clear_draft();break;
    case FOCUS:typing=true;app.dirty=true;break;
    case PLUS:
        if(!media_ready()){notice("Medien benötigen Noise und Freigabe");break;}
        typing=false;app.page=ATTACH;app.dirty=true;break;
    case CLOSE:app.page=CHAT;app.viewing=0;typing=false;notice("");break;
    case PHOTO_PICK:case VOICE_PICK:
        app.page=CHAT;app.dirty=true;request_pick(id==PHOTO_PICK?PHOTO:VOICE);break;
    default:
        if(id>=ITEM&&id<ITEM+(int)app.count){
            Message *m=app.rows+(id-ITEM);
            if(m->type==VOICE)phone.play(m->handle);
            if(m->type==PHOTO){app.page=VIEW;app.viewing=m->handle;typing=false;app.dirty=true;}
        }else if(id>=PEER&&id<PEER+CONTACT_MAX)open_chat(id-PEER);
    }
}
static void panel(int y,int h){
    list=box(root,0,y,480,h,0,BG);lv_obj_add_flag(list,LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_scroll_dir(list,LV_DIR_VER);lv_obj_set_scrollbar_mode(list,LV_SCROLLBAR_MODE_AUTO);
}
static void emblem(lv_obj_t *p,int x,int y){
    lv_obj_t *o=box(p,x,y,54,54,27,DISC);
    for(int i=0;i<5;i++){
        int h=(int[]){10,22,32,22,10}[i];box(o,11+7*i,27-h/2,4,h,2,GOLD);
    }
}
static void badge(lv_obj_t *p,unsigned n){
    if(!n)return;
    char s[8];snprintf(s,sizeof s,"%u",n>999?999:n);
    lv_obj_t *o=box(p,379,24,36,26,13,GOLD);
    lv_obj_t *l=label(o,0,0,32,sub,BG,s);lv_obj_set_style_text_align(l,LV_TEXT_ALIGN_CENTER,0);lv_obj_center(l);
}
static const char *trust(Contact *c){
    if(!c->online)return "Offline";
#ifdef LIVE
    if(!live_known(c->peer.fingerprint))return "Identität nicht freigegeben";
#endif
    if(!c->peer.session_active)return "In Reichweite";
    if(!c->peer.signing_proof)return "Noise wird geprüft";
    return c->media?"Noise bestätigt  ·  Medien":"Noise bestätigt";
}
static void nearby(void){
    unsigned n=0;
    for(int i=0;i<CONTACT_MAX;i++)n+=app.people[i].online;
    label(root,24,56,285,display,FG,"Bitchat");
    button(root,344,52,112,44,"Sperren",LOCK,false);
    if(app.state!=SGBC_RUNNING){
        emblem(root,213,268);
        bool off=app.state==SGBC_OFF;
        const char *inactive="Mesh ist aus";
#ifdef LIVE
        inactive=live_status();
#endif
        lv_obj_t *l=label(root,0,345,480,title,FG,off?inactive:app.state==SGBC_STARTING?"Mesh startet …":"Mesh stoppt …");
        lv_obj_set_style_text_align(l,LV_TEXT_ALIGN_CENTER,0);
        l=label(root,0,389,480,sub,MUTED,"Direkt über Bluetooth · ohne Internet");
        lv_obj_set_style_text_align(l,LV_TEXT_ALIGN_CENTER,0);
        if(off)button(root,52,662,376,58,"Bitchat starten",START,true);
        else if(app.state==SGBC_STARTING)button(root,120,662,240,54,"Abbrechen",STOP,false);
        return;
    }
    char info[64];snprintf(info,sizeof info,"Bluetooth aktiv   ·   %u in der Nähe",n);
    box(root,26,112,8,8,4,GOLD);label(root,43,106,380,sub,MUTED,info);
    lv_obj_t *o=box(root,20,151,440,92,23,UI_C_ROW_SELECTED);
    lv_obj_set_style_border_width(o,1,0);lv_obj_set_style_border_color(o,C(UI_C_ROUTE_LINE),0);
    clickable(o,MESH);emblem(o,16,19);label(o,86,22,280,bold,FG,"Öffentliches Mesh");
    label(o,86,49,288,sub,GOLD,"Für alle in Reichweite");badge(o,app.public_unread);
    label(root,24,274,400,title,FG,"Private Chats");
    panel(318,366);int y=0;
    for(int pass=0;pass<2;pass++)for(int i=0;i<CONTACT_MAX;i++){
        Contact *c=app.people+i;if(!c->used||c->online==pass)continue;
        o=box(list,20,y,440,80,18,TILE);clickable(o,PEER+i);
        lv_obj_t *avatar=box(o,14,14,52,52,26,c->online?DISC:UI_C_KEY);
        char a[4]="?";char first=c->peer.nickname[0];if(first>32&&first<127)a[0]=first;
        lv_obj_t *letter=label(avatar,0,0,46,title,c->online?GOLD:MUTED,a);
        lv_obj_set_style_text_align(letter,LV_TEXT_ALIGN_CENTER,0);lv_obj_center(letter);
        label(o,82,16,280,bold,FG,c->peer.nickname);label(o,82,43,290,sub,MUTED,trust(c));
        if(c->unread)badge(o,c->unread);else label(o,399,24,29,title,MUTED,">");
        y+=88;
    }
    if(!y)label(list,25,30,408,body,MUTED,"Suche nach Geräten in der Nähe …");
    button(root,20,720,440,54,"Mesh stoppen",STOP,false);
}
static bool visible(Message *m){
    return app.target<0?!m->priv:m->priv&&!memcmp(m->fp,app.people[app.target].peer.fingerprint,32);
}
static void bubbles(void){
    int y=8;
    for(unsigned i=0;i<app.count;i++){
        Message *m=app.rows+i;if(!visible(m))continue;
        bool own=m->mine;uint32_t color=own?BG:FG;
        int pad=(!own&&!m->priv)?22:0;
        lv_obj_t *o=box(list,own?120:18,y,342,80,20,own?GOLD:UI_C_RECEIVED_BUBBLE);
        if(pad)label(o,16,10,303,sub,GOLD,name_of(m->fp));
        int h=34;
        if(!m->type){
            lv_obj_t *l=label(o,16,12+pad,310,body,color,m->text);
            lv_label_set_long_mode(l,LV_LABEL_LONG_WRAP);lv_obj_set_height(l,LV_SIZE_CONTENT);
            lv_obj_update_layout(l);h=lv_obj_get_height(l);
        }else{
            clickable(o,ITEM+i);
            label(o,16,14,310,bold,color,m->type==PHOTO?"Bild öffnen   ·   JPEG":"Abspielen   ·   Sprachnachricht");
        }
        static const char *states[]={"Wartet","Gesendet","Zugestellt","Gelesen","Fehlgeschlagen"};
        char s[72];unsigned t=(unsigned)(m->stamp/60000%1440);
        snprintf(s,sizeof s,"%02u:%02u UTC%s%s",t/60,t%60,own?"   ·   ":"",own?(m->type&&m->delivery==SGBC_SENT?"Übergeben":states[m->delivery]):"");
        label(o,16,pad+h+18,312,small,own?0x493708:MUTED,s);
        lv_obj_set_height(o,h+pad+42);y+=h+pad+52;
    }
    if(y==8)label(list,26,48,420,body,MUTED,app.target<0?"Noch keine öffentlichen Nachrichten":"Schreibe die erste private Nachricht.");
    lv_obj_update_layout(list);lv_obj_scroll_to_y(list,y,LV_ANIM_OFF);
}
static void keyboard_done(lv_event_t *e){(void)e;typing=false;app.dirty=true;}
static void conversation(void){
    Contact *c=app.target<0?NULL:app.people+app.target;
    button(root,16,48,48,48,"<",BACK,false);
    label(root,78,43,282,title,FG,c?c->peer.nickname:"Mesh");
    label(root,78,79,294,sub,GOLD,c?trust(c):"Öffentlich · unverschlüsselt");
    button(root,368,49,96,44,"Sperren",LOCK,false);
    int base=typing?468:716;
    panel(116,base-157);bubbles();
    bool priv=c!=NULL;
    if(priv)button(root,15,base,46,48,"+",PLUS,false);
    int x=priv?69:15;
    draft=lv_textarea_create(root);lv_obj_set_pos(draft,x,base);lv_obj_set_size(draft,358-x,50);
    lv_textarea_set_one_line(draft,true);lv_textarea_set_max_length(draft,priv?255:1024);
    lv_obj_set_style_bg_color(draft,C(TILE),0);lv_obj_set_style_text_color(draft,C(FG),0);
    lv_obj_set_style_text_font(draft,body,0);lv_obj_set_style_radius(draft,22,0);
    lv_obj_set_style_border_color(draft,C(UI_C_TILE_BORDER),0);lv_obj_set_style_pad_all(draft,12,0);
    lv_textarea_set_placeholder_text(draft,priv?"Private Nachricht":"An alle schreiben");
    lv_textarea_set_text(draft,saved);lv_textarea_set_cursor_pos(draft,LV_TEXTAREA_CURSOR_LAST);
#ifndef PREVIEW
    lv_obj_add_event_cb(draft,action,LV_EVENT_CLICKED,(void*)FOCUS);
#endif
    button(root,366,base,100,50,"Senden",SEND,true);
    if(typing){
        kb=lv_keyboard_create(root);lv_obj_set_size(kb,480,248);lv_keyboard_set_textarea(kb,draft);
        lv_obj_set_style_bg_color(kb,C(TILE),0);lv_obj_set_style_bg_color(kb,C(UI_C_KEY),LV_PART_ITEMS);
        lv_obj_set_style_text_color(kb,C(FG),LV_PART_ITEMS);
        lv_obj_add_event_cb(kb,keyboard_done,LV_EVENT_READY,NULL);lv_obj_add_event_cb(kb,keyboard_done,LV_EVENT_CANCEL,NULL);
    }
    if(app.page==ATTACH||app.page==VIEW){
        lv_obj_t *sheet=box(root,0,116,480,684,0,BG);
        lv_obj_add_flag(sheet,LV_OBJ_FLAG_CLICKABLE);
        if(app.page==ATTACH){
            label(sheet,24,130,420,title,FG,"Privat senden");
            label(sheet,24,176,424,sub,MUTED,"Noise bestätigt · bis 15 KiB");
            button(sheet,24,236,432,60,"Bild auswählen",PHOTO_PICK,false);
#ifdef LIVE
            button(sheet,24,312,432,60,"Sprachnachricht auswählen",VOICE_PICK,false);
            label(sheet,24,397,422,sub,GOLD,"JPEG oder M4A · verschlüsselt");
#else
            button(sheet,24,312,432,60,"Sprachnachricht aufnehmen",VOICE_PICK,false);
#ifdef PREVIEW
            label(sheet,24,397,422,sub,GOLD,"Vorschau mit Testbild und Testton");
#endif
#endif
        }else{
            size_t n=0;const uint8_t *p=phone.borrow(app.viewing,PHOTO,&n);
            if(p&&n<=FILE_LIMIT){
                if(decode(p,n)){
                    lv_image_header_t head=image.header;
                    lv_obj_t *pic=lv_image_create(sheet);lv_image_set_src(pic,&image);
                    lv_image_set_scale(pic,256*390/(head.w>head.h?head.w:head.h));lv_obj_align(pic,LV_ALIGN_CENTER,0,-66);
                }else label(sheet,54,205,380,body,MUTED,"Bild kann nicht angezeigt werden");
            }
        }
        button(sheet,62,556,356,54,"Schließen",CLOSE,false);
    }
}
void render(void){
    if(!root)return;
    if(draft&&app.page!=HOME&&!app.locked){
        const char *s=lv_textarea_get_text(draft);
        size_t n=strlen(s);
        if(n<sizeof saved)memcpy(saved,s,n+1);
        else {erase_bytes(saved,sizeof saved);notice("UTF-8-Limit überschritten");}
        if(n)erase_bytes((void*)s,n);
    }
    lv_obj_clean(root);draft=kb=list=NULL;forget_image();
    lv_obj_set_style_bg_color(root,C(BG),0);lv_obj_set_style_bg_opa(root,255,0);
    lv_obj_remove_flag(root,LV_OBJ_FLAG_SCROLLABLE);
    label(root,24,13,220,small,GOLD,"SimpleGo");
#ifdef LIVE
    label(root,365,13,110,small,GOLD,"COM6");
#elif defined(PREVIEW)
    label(root,365,13,110,small,MUTED,"VORSCHAU");
#endif
    if(app.locked){
        emblem(root,213,263);label(root,129,354,260,title,FG,"Bitchat gesperrt");
        button(root,56,645,368,56,"Profil entsperren",UNLOCK,true);
    }else if(app.page==HOME)nearby();else conversation();
    if(*app.notice&&!app.locked)label(root,24,typing?437:688,430,sub,UI_C_WARNING,app.notice);
    app.dirty=false;
}
void ui_tick(void){tick_app();if(app.dirty)render();}
void ui_char(unsigned c){
    if(!draft||app.locked||app.page!=CHAT)return;
    if(c==13){if(send_text(lv_textarea_get_text(draft)))clear_draft();}
    else if(c==8)lv_textarea_delete_char(draft);
    else if(c>=32&&c!=127&&c<0xd800){char s[4]={0};if(c<128)s[0]=c;else if(c<2048){s[0]=192|(c>>6);s[1]=128|(c&63);}else{s[0]=224|(c>>12);s[1]=128|((c>>6)&63);s[2]=128|(c&63);}lv_textarea_add_text(draft,s);}
}




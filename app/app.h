// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "phone_app.h"
#ifdef ESP_PLATFORM
#define CHAT_RAM __attribute__((section(".ext_ram.bss")))
#else
#define CHAT_RAM
#endif
#define BC_APP_ID SIMPLEGO_BITCHAT_ID
#define HISTORY 32
#define CONTACT_MAX 32
#define FILE_LIMIT 15360
enum { TEXT, PHOTO, VOICE };
enum { HOME, CHAT, ATTACH, VIEW };
typedef struct {
    uint8_t fp[32];
    bool mine,priv;
    int type,delivery;
    uint64_t id,stamp,handle;
    char text[SGBC_PUBLIC_MAX+1];
} Message;
typedef struct {
    sgbc_peer_t peer;
    bool used,online,media;
    unsigned unread;
} Contact;
typedef struct {
    Contact people[CONTACT_MAX];
    Message rows[HISTORY];
    unsigned count,public_unread;
    int page,target;
    sgbc_state_t state;
    bool locked,dirty;
    uint64_t viewing;
    char notice[96];
} App;
extern App app;
typedef BitchatPhone Phone;
extern Phone phone;
void bind_phone(const Phone*);
bool bitchat_open(const Phone*);
void bitchat_lock(void);
bool bitchat_unlock(void);
bool bitchat_quiescent(void);
bool start_app(void);
void stop_app(bool lock);
void tick_app(void);
void open_chat(int target);
void home(void);
bool send_text(const char*);
bool send_attachment(uint64_t owned,unsigned kind);
void picked(uint64_t ticket,uint64_t owned,unsigned kind);
uint64_t picker_ticket(void);
void request_pick(unsigned kind);
void notice(const char*);
const char *name_of(const uint8_t*);
bool media_ready(void);
bool receive_file(const uint8_t*,unsigned,const uint8_t*,size_t);
bool capability(const uint8_t*,const uint8_t*,uint64_t);
void file_result(uint64_t,bool);
void file_binding(void);
bool file_submit(const uint8_t*,uint64_t,unsigned);
void file_cancel(void);
void file_reap(void);
void erase_bytes(void*,size_t);
void render(void);
void ui_clear(void);
void ui_tick(void);
void ui_mount(void *root);
void ui_char(unsigned code);
#ifdef LIVE
bool live_media_allowed(const uint8_t*);
bool live_known(const uint8_t*);
const char *live_status(void);
bool live_init(void);
void live_close(void);
int live_test(void);
#endif




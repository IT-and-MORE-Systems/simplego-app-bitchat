#pragma once
#include "simplego_bitchat.h"
#define SIMPLEGO_BITCHAT_ID "simplego.bitchat"
enum { BITCHAT_PHOTO=1, BITCHAT_VOICE=2 };
// The Phone supplies policy, sealed profile, trusted time and owned media handles.
// Providers are nonblocking. Import copies before return. Each handle is unique.
typedef struct {
    sgbc_host_t service;
    bool (*unlocked)(void);
    bool (*commit)(const uint8_t*,const uint8_t*,uint64_t);
    uint64_t (*store)(unsigned,const uint8_t*,size_t);
    const uint8_t *(*borrow)(uint64_t,unsigned,size_t*);
    void (*release)(uint64_t);
    void (*cancel)(void);
    void (*pick)(unsigned);
    void (*play)(uint64_t);
    void (*request_unlock)(void);
} BitchatPhone;
bool bitchat_open(const BitchatPhone *owner);
void bitchat_lock(void);
bool bitchat_unlock(void);
bool bitchat_quiescent(void);
uint64_t bitchat_picker_ticket(void);
void bitchat_picked(uint64_t ticket,uint64_t owned,unsigned kind);

// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include "simplego_bitchat.h"
enum { HELLO=1, BEGIN_BLE, POLL, END_BLE, POST, FILE_PUT, FILE_GET, PEER, MESSAGE, DELIVERY, MEDIA, SUBMITTED };
#define FILE_CAP 15360u
#define BLOCK 1024u
#define MAGIC 0x31434253u
#define LEASE_US 8000000LL
typedef struct __attribute__((packed)){
    uint32_t magic,seq,epoch;
    uint8_t cookie[16];
    uint8_t op,state,kind,status,connected;
    uint64_t id,stamp;
    uint8_t fp[32];
    uint32_t total,offset;
    uint16_t n;
    uint8_t data[BLOCK+1];
} Packet;
#define HEADER offsetof(Packet,data)
#define SEALED (sizeof(Packet)+28)
#define HEX_CAP (2*SEALED+4)
static inline bool chunk(const Packet *p,uint32_t offset,uint32_t total){
    return p->n>0&&p->n<=BLOCK&&p->offset==offset&&p->total==total&&
        total<=FILE_CAP&&offset<total&&p->n<=total-offset&&(p->kind==1||p->kind==2);
}
static inline void hexout(char *s,const uint8_t *b,size_t n){
    const char *d="0123456789abcdef";
    for(size_t i=0;i<n;i++){s[2*i]=d[b[i]>>4];s[2*i+1]=d[b[i]&15];}
}
static inline int unhex(uint8_t *b,const char *s,size_t n){
    if(n%2||n>2*SEALED)return -1;
    for(size_t i=0;i<n;i++){
        unsigned c=(unsigned char)s[i];
        if(c>='0'&&c<='9')c-='0';else if(c>='a'&&c<='f')c=c-'a'+10;else return -1;
        if(i&1)b[i/2]|=c;else b[i/2]=(uint8_t)(c<<4);
    }
    return (int)n/2;
}
static inline bool shape(const Packet *p,size_t n){
    return n>=HEADER&&p->magic==MAGIC&&p->n<=BLOCK&&n==HEADER+p->n;
}

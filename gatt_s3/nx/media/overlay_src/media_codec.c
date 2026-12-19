// SPDX-License-Identifier: AGPL-3.0-only
#include "media_codec.h"
#include "bc_wire.h"
#include <string.h>

static uint32_t get_be(const uint8_t *p, unsigned n) {
    uint32_t x=0;
    while (n--) x=(x<<8)|*p++;
    return x;
}

static void put_be(uint8_t *p, unsigned n, uint32_t v) {
    while (n) {p[--n]=(uint8_t)v; v>>=8;}
}

static bool valid(const media_file_t *f) {
    bc_text_t checked;
    return f && f->name.len<=BC_FRAME_MAX && f->mime.len<=BC_FRAME_MAX &&
        f->content.len<=BC_FRAME_MAX && (f->content.data || !f->content.len) &&
        bc_public_decode(f->name.data,f->name.len,&checked) &&
        bc_public_decode(f->mime.data,f->mime.len,&checked);
}

bool media_file_parse(const uint8_t *p, size_t n, media_file_t *out) {
    if (!out) return false;
    *out=(media_file_t){0};
    if (!p || n>BC_FRAME_MAX) return false;
    media_file_t f={0};
    unsigned seen=0;
    uint32_t declared=0;
    while (n) {
        const unsigned tag=*p++;
        --n;
        const unsigned h=tag==4 ? 4 : 2;
        if (n<h) return false;
        const uint32_t size=get_be(p,h);
        n-=h; p+=h;
        if (size>n) return false;
        if (tag>=1 && tag<=4) {
            if (seen & (1u<<tag)) return false;
            seen|=1u<<tag;
            if (tag==1) f.name=(bc_text_t){p,size};
            if (tag==2) {
                if (size!=4) return false;
                declared=get_be(p,4);
            }
            if (tag==3) f.mime=(bc_text_t){p,size};
            if (tag==4) f.content=(bc_payload_view_t){p,size};
        }
        n-=size; p+=size;
    }
    if (seen!=30 || declared!=f.content.len || !valid(&f)) return false;
    *out=f;
    return true;
}

bool media_file_emit(const media_file_t *f, uint8_t *data, size_t cap, size_t *written) {
    if (!written) return false;
    *written=0;
    if (!data || !valid(f)) return false;
    const size_t n=18+f->name.len+f->mime.len+f->content.len;
    if (n>cap || n>BC_FRAME_MAX) return false;
    uint8_t *p=data;
    *p++=1; put_be(p,2,(uint32_t)f->name.len); p+=2;
    memcpy(p,f->name.data,f->name.len); p+=f->name.len;
    *p++=2; put_be(p,2,4); p+=2;
    put_be(p,4,(uint32_t)f->content.len); p+=4;
    *p++=3; put_be(p,2,(uint32_t)f->mime.len); p+=2;
    memcpy(p,f->mime.data,f->mime.len); p+=f->mime.len;
    *p++=4; put_be(p,4,(uint32_t)f->content.len); p+=4;
    if (f->content.len) memcpy(p,f->content.data,f->content.len);
    *written=n;
    return true;
}

bool media_voice_parse(const uint8_t *p, size_t n, media_voice_t *out) {
    if (!out) return false;
    *out=(media_voice_t){0};
    if (!p || n<11 || n>210) return false;
    media_voice_t v={.burst=p,.sequence=(uint16_t)get_be(p+8,2),.flags=p[10]};
    p+=11; n-=11;
    switch (v.flags) {
    case 1:
        if (n!=1 || *p!=1) return false;
        break;
    case 2:
        if (n!=6) return false;
        v.total=(uint16_t)get_be(p,2);
        v.duration_ms=get_be(p+2,4);
        break;
    case 4:
        if (n) return false;
        break;
    case 0:
        if (!n) return false;
        while (n) {
            if (n<2 || v.count>=8) return false;
            uint32_t len=get_be(p,2);
            n-=2; p+=2;
            if (!len || len>n) return false;
            v.frame[v.count++]=(bc_payload_view_t){p,len};
            n-=len; p+=len;
        }
        break;
    default: return false;
    }
    *out=v;
    return true;
}


// Hardware-free harness. The actual device queue and buffer functions are included unchanged.
#include <assert.h>
#include <stdio.h>
#include <stdatomic.h>
#include "protocol.h"
#define sodium_memcmp memcmp
#define sodium_memzero(p,n) memset(p,0,n)
#define PM_BIT 256
typedef unsigned psa_key_id_t;
typedef struct {const uint8_t *data;size_t len;} Slice;
typedef struct {Slice name,mime,content;} media_file_t;
static struct {unsigned proved,state,pending;uint8_t peer[32];} pm_binding;
#include "device_under_test.inc"
int main(void){
    static Console storage;u=&storage;u->pin[0]=1;bridge_link(1);
    uint8_t signing[32]={1};
    Packet p={.id=1,.epoch=1,.total=FILE_CAP,.kind=2,.n=BLOCK,.fp={1}},r={0};
    assert(!upload(&p));
    assert(commit_media(NULL,p.fp,signing,PM_BIT));
    p.fp[0]=3;assert(!upload(&p));p.fp[0]=1;
    p.offset=1;assert(!upload(&p));p.offset=0;
    for(unsigned i=0;i<15;i++){
        memset(p.data,1+i,BLOCK);
        assert(upload(&p)&&!upload(&p));p.offset+=BLOCK;
    }
    bridge_pump(false);media_file_t f;
    assert(media_load(NULL,2,&f)&&f.content.len==FILE_CAP&&f.content.data[BLOCK]==2);
    assert(media_store(NULL,2,f.content.data,FILE_CAP)&&!media_store(NULL,2,f.content.data,1));
    pm_binding.state=4;bridge_pump(true);next_event(&r);
    assert(r.op==SUBMITTED&&r.kind&&r.id==1);
    next_event(&r);assert(r.op==MEDIA&&r.kind==2&&r.total==FILE_CAP);
    for(p.offset=0;p.offset<FILE_CAP;p.offset+=BLOCK){
        assert(download(&p,&r)&&chunk(&r,p.offset,FILE_CAP)&&!download(&p,&r));
        for(unsigned j=0;j<BLOCK;j++)assert(r.data[j]==1+p.offset/BLOCK);
    }
    for(unsigned j=0;j<FILE_CAP;j++)assert(!u->tx.bytes[j]&&!u->rx.bytes[j]);
    sgbc_peer_t peer={.fingerprint={1},.nickname="A",.session_active=true,.signing_proof=true};
    peer_event(&peer,SGBC_PEER_JOINED);next_event(&r);assert(r.op==PEER&&r.status==3);
    sgbc_message_t m={.peer_fp={1},.is_private=true,.text="a",.text_len=1};
    message_event(&m);next_event(&r);assert(r.op==MESSAGE&&r.n==1);
    message_event(&m);bridge_link(2);next_event(&r);assert(r.op==POLL);
    m.peer_fp[0]=2;message_event(&m);assert(u->get==u->put);
    for(unsigned i=0;i<13;i++)delivery_event(1,SGBC_READ);
    assert(u->overflow&&u->put-u->get==12);
    puts("PASS device queue, authentication gates, transfer ordering, duplicates, cleanup and route changes");
}

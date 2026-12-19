// SPDX-License-Identifier: AGPL-3.0-only
/* Synthetic public gossip fixtures. No identities or packet data are printed. */
#include "bc_history.h"
#include "bc_crypto.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static unsigned long checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr, "history failed at line %d\n", __LINE__); exit(1); } } while (0)
#define UTC UINT64_C(1800000000000)
#define RSR 16u

typedef struct {
    bc_history_t h;
    bc_mesh_t m;
    bc_link_t l;
    uint8_t id[8], pk[32], sk[64], public_test[32];
} node_t;

typedef struct {
    uint8_t bytes[1200];
    size_t n;
} frame_t;

static bc_rx_t view;
static const uint8_t broadcast[8] = {255,255,255,255,255,255,255,255};
static const uint8_t empty[] = {1,0,1,7, 2,0,4,0,0,0,1, 3,0,0};
static const uint8_t *denied;

static bool policy(const uint8_t fp[32], const uint8_t signing[32])
{
    return fp && (!denied || sodium_memcmp(denied, signing, 32));
}

static node_t *create(unsigned value)
{
    node_t *n = calloc(1, sizeof *n);
    CHECK(n && crypto_sign_keypair(n->pk, n->sk) == 0);
    memset(n->public_test, (int)value, sizeof n->public_test);
    CHECK(bc_peer_id(n->public_test, n->id));
    n->l = (bc_link_t){.self=n->id, .ingress=1, .links=7, .now_ms=1000, .utc_ms=UTC};
    return n;
}

static void destroy(node_t *n)
{
    bc_history_clear(&n->h);
    uint8_t any = 0;
    for (size_t i = 0; i < sizeof n->h; ++i) any |= ((uint8_t *)&n->h)[i];
    CHECK(!any);
    bc_mesh_clear(&n->m);
    sodium_memzero(n, sizeof *n);
    free(n);
}

static frame_t make(node_t *n, uint8_t type, const uint8_t *to, uint64_t stamp,
                    const uint8_t *data, size_t len, bool compress)
{
    frame_t f = {0};
    uint8_t sig[64];
    bc_packet_t p = {.version=1, .type=type, .ttl=type == BC_SYNC ? 0 : 7,
                     .sender=n->id, .recipient=to, .timestamp=stamp};
    CHECK(bc_prepare(&n->m.work, &p, data, len, compress));
    CHECK(bc_sign(&n->m.work, &p, n->sk, sig));
    p.signature = sig;
    CHECK(bc_encode(&p, false, f.bytes, sizeof f.bytes, &f.n));
    return f;
}

static frame_t announce(node_t *a, node_t *b)
{
    uint8_t v[96], name = 'x';
    size_t n;
    bc_announce_t ann = {.nickname={&name,1}, .noise_public_key={a->public_test,32},
                         .signing_public_key={a->pk,32}};
    CHECK(bc_announce_encode(&ann, v, sizeof v, &n));
    frame_t f = make(a, BC_ANNOUNCE, NULL, UTC, v, n, false);
    CHECK(bc_mesh_ingest(&b->m,&b->l,f.bytes,f.n,&view) == BC_DISCOVERED);
    return f;
}

static bool remember(node_t *n, const frame_t *f)
{
    return bc_history_note(&n->h, &n->m, f->bytes, f->n, n->l.utc_ms);
}

static bc_rx_status_t receive(node_t *n, const node_t *peer, const frame_t *f)
{
    return bc_history_receive(&n->h, &n->m, &n->l, peer ? peer->id : NULL, 42,
                              f->bytes, f->n, &view);
}

static bool transmit(node_t *n, node_t *peer, frame_t *f)
{
    return bc_history_poll(&n->h, &n->m, &n->l, peer->id, 42, f->bytes, 512, &f->n);
}

static frame_t ask(node_t *a, node_t *b)
{
    frame_t f;
    CHECK(bc_history_request(&a->h, &a->m, &a->l, b->id, a->sk,
                             f.bytes, sizeof f.bytes, &f.n));
    CHECK(f.n <= 155 && f.bytes[1] == BC_SYNC && f.bytes[2] == 0);
    return f;
}

static void advance(node_t *a, unsigned ms)
{
    a->l.now_ms += ms;
    a->l.utc_ms += ms;
}

static void exchange(void)
{
    node_t *a = create(1), *b = create(2), *c = create(3);
    frame_t out, req;
    CHECK(!bc_history_request(&a->h, &a->m, &a->l, b->id, a->sk,
                              req.bytes, sizeof req.bytes, &req.n));
    announce(a,b);
    announce(b,a);
    req = ask(a,b);
    frame_t ca = announce(c,b);
    const uint8_t data[3] = {97,98,99};
    frame_t msg = make(c,BC_PUBLIC,broadcast,UTC+1,data,sizeof data,false);
    CHECK(remember(b,&ca) && remember(b,&msg) && !remember(b,&msg));
    b->l.allow_peer = policy;
    denied = a->pk;
    CHECK(receive(b,a,&req) == BC_REJECTED);
    denied = NULL;
    CHECK(receive(b,a,&req) == BC_INCOMPLETE);
    CHECK(receive(b,a,&req) == BC_DUPLICATE);
    CHECK(transmit(b,a,&out) && out.n == ca.n);
    CHECK(out.bytes[1] == BC_ANNOUNCE && !out.bytes[2] && (out.bytes[11] & RSR));
    CHECK(receive(a,b,&out) == BC_REJECTED);
    bc_history_sent(&a->h,&a->l,b->id,42);
    CHECK(receive(a,c,&out) == BC_REJECTED);
    CHECK(bc_history_receive(&a->h,&a->m,&a->l,b->id,43,out.bytes,out.n,&view) == BC_REJECTED);
    a->l.ingress = 2;
    CHECK(receive(a,b,&out) == BC_REJECTED);
    a->l.ingress = 1;
    a->l.relay = true;
    out.bytes[2] = 1;
    CHECK(receive(a,b,&out) == BC_REJECTED);
    out.bytes[2] = 0;
    out.bytes[out.n - 1] ^= 1;
    CHECK(receive(a,b,&out) == BC_REJECTED);
    out.bytes[out.n - 1] ^= 1;
    a->l.allow_peer = policy;
    denied = c->pk;
    CHECK(receive(a,b,&out) == BC_REJECTED);
    denied = NULL;
    CHECK(receive(a,b,&out) == BC_DISCOVERED && view.decoded.packet.rsr);
    CHECK(remember(a,&out) && receive(a,b,&out) == BC_DUPLICATE);
    CHECK(!transmit(b,a,&out));
    advance(b,20);
    CHECK(transmit(b,a,&out) && out.n == msg.n && out.bytes[1] == BC_PUBLIC);
    CHECK(!memcmp(out.bytes+12,msg.bytes+12,msg.n-12));
    CHECK(receive(a,b,&out) == BC_RECEIVED && view.decoded.packet.rsr);
    CHECK(view.text.len == sizeof data && !memcmp(view.text.data,data,sizeof data));
    CHECK(!a->m.counts.scheduled && remember(a,&out));
    out.bytes[11] &= (uint8_t)~RSR;
    CHECK(bc_mesh_ingest(&a->m,&a->l,out.bytes,out.n,&view) == BC_DUPLICATE);
    CHECK(!transmit(b,a,&out));
    advance(a,1000);
    req = ask(a,b);
    CHECK(receive(b,a,&req) == BC_REJECTED);
    advance(b,5000);
    CHECK(receive(b,a,&req) == BC_INCOMPLETE);
    CHECK(!transmit(b,a,&out)); /* All known from GCS. */
    advance(a,29000);
    ca.bytes[2] = 0;
    ca.bytes[11] |= RSR;
    CHECK(receive(a,b,&ca) == BC_REJECTED);
    bc_history_expire(&a->h, UTC+60001);
    CHECK(!a->h.item[0].len && a->h.item[1].len);
    bc_history_expire(&a->h, 0);
    CHECK(!a->h.item[1].len);
    destroy(a); destroy(b); destroy(c);
}

static void filters(void)
{
    node_t *a = create(1), *b = create(2), *c = create(3);
    announce(a,b); announce(b,a); announce(c,b); announce(c,a);
    uint8_t data[120];
    for (size_t i = 0; i < 10; ++i) {
        memset(data, 'A'+(int)i, sizeof data);
        frame_t msg = make(c, BC_PUBLIC, NULL, UTC+i, data, sizeof data, true);
        CHECK(msg.bytes[11] & 4);
        CHECK(remember(a,&msg) && remember(b,&msg));
    }
    /* Independent SHA-256 and unsigned bit packing calculation in Python
     * per the published mobile PacketIdUtil and GCSFilter algorithms. */
    CHECK(a->h.item[0].hash == UINT64_C(8585026760813088176));
    const uint8_t expected[] = {1,0,1,7, 2,0,4,0,0,5,0, 3,0,11,
        0x03,0x95,0x80,0x6b,0x05,0x80,0xd6,0x70,0xbd,0x45,0x50, 4,0,1,3, 5,0,8};
    frame_t req = ask(a,b), out;
    bc_decoded_t d;
    CHECK(bc_decode(&a->m.work, req.bytes, req.n, &d) && d.len == sizeof expected + 8);
    CHECK(!memcmp(d.data,expected,sizeof expected));
    CHECK(receive(b,a,&req) == BC_INCOMPLETE && !transmit(b,a,&out));
    /* Android form, no options, destination omitted. */
    advance(b,5000);
    req = make(a,BC_SYNC,NULL,UTC+1,empty,sizeof empty,false);
    CHECK(receive(b,a,&req) == BC_INCOMPLETE);
    for (size_t i = 0; i < 8; ++i) {
        CHECK(transmit(b,a,&out));
        CHECK(bc_decode(&b->m.work,out.bytes,out.n,&d));
        CHECK(d.packet.rsr && !d.packet.ttl && d.packet.timestamp == UTC+i);
        CHECK(bc_verify(&b->m.work,&d.packet,c->pk));
        advance(b,20);
    }
    CHECK(!transmit(b,a,&out));
    /* Explicit iOS type mask and inclusive millisecond cursor. */
    uint8_t v[64];
    memcpy(v,empty,sizeof empty);
    memcpy(v+14,(uint8_t[]){4,0,2,2,4,5,0,8},8);
    for (unsigned i=0;i<8;i++) v[22+i]=(uint8_t)((UTC+9) >> ((7-i)*8));
    req = make(a,BC_SYNC,b->id,UTC+2,v,30,false);
    advance(b,5000);
    CHECK(receive(b,a,&req) == BC_INCOMPLETE);
    CHECK(transmit(b,a,&out) && bc_decode(&b->m.work,out.bytes,out.n,&d));
    CHECK(d.packet.timestamp == UTC+9 && !transmit(b,a,&out));
    /* Sender revalidation, expiry and link-reuse checks. */
    req = make(a,BC_SYNC,b->id,UTC+3,v,30,false);
    advance(b,5000);
    CHECK(receive(b,a,&req) == BC_INCOMPLETE);
    CHECK(!bc_history_poll(&b->h,&b->m,&b->l,a->id,77,out.bytes,512,&out.n));
    CHECK(!transmit(b,c,&out));
    b->m.bindings[1].signing[0] ^= 1;
    CHECK(!transmit(b,a,&out));
    b->m.bindings[1].signing[0] ^= 1;
    req = make(a,BC_SYNC,b->id,UTC+4,v,30,false);
    advance(b,5000);
    CHECK(receive(b,a,&req) == BC_INCOMPLETE);
    advance(b,5000);
    CHECK(!transmit(b,a,&out));
    destroy(a); destroy(b); destroy(c);
}

static void invalid(void)
{
    node_t *a = create(1), *b = create(2), *c = create(3);
    announce(a,b); announce(b,a); announce(c,b);
    frame_t good = ask(a,b), f = good;
    f.bytes[2] = 7;
    CHECK(receive(b,a,&f) == BC_REJECTED);
    CHECK(receive(b,c,&good) == BC_REJECTED);
    CHECK(receive(b,NULL,&good) == BC_REJECTED);
    f = good; f.bytes[11] |= RSR;
    CHECK(receive(b,a,&f) == BC_REJECTED);
    f = good; f.bytes[f.n-1] ^= 1;
    CHECK(receive(b,a,&f) == BC_REJECTED);
    f = good; f.bytes[11] &= (uint8_t)~2u; f.n -= 64;
    CHECK(receive(b,a,&f) == BC_REJECTED);
    f = make(a,BC_SYNC,c->id,UTC,empty,sizeof empty,false);
    CHECK(receive(b,a,&f) == BC_REJECTED);
    f = make(a,BC_SYNC,b->id,UTC-120001,empty,sizeof empty,false);
    CHECK(receive(b,a,&f) == BC_REJECTED);
    f = make(a,BC_SYNC,b->id,UTC+120001,empty,sizeof empty,false);
    CHECK(receive(b,a,&f) == BC_REJECTED);
    for (size_t i = 0; i < sizeof empty; ++i) {
        f = make(a,BC_SYNC,b->id,UTC,empty,i,false);
        CHECK(receive(b,a,&f) == BC_REJECTED);
    }
    uint8_t v[1100] = {0};
    const uint8_t bad[][5] = {{1,0,1,7,0},{4,0,1,4,0},{5,0,2,0,0},{6,0,1,1,0},
                              {7,0,1,1,0},{255,0,1,1,0},{4,0,0,0,0}};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        memcpy(v,empty,sizeof empty); memcpy(v+14,bad[i],5);
        f = make(a,BC_SYNC,b->id,UTC,v,17+bad[i][2],false);
        CHECK(receive(b,a,&f) == BC_REJECTED);
    }
    memcpy(v,empty,sizeof empty);
    for (unsigned i = 0; i < 256; ++i) {
        if (i > 0 && i <= 32) continue;
        v[3]=(uint8_t)i;
        f = make(a,BC_SYNC,b->id,UTC,v,14,false);
        CHECK(receive(b,a,&f) == BC_REJECTED);
    }
    memcpy(v,empty,sizeof empty);
    v[10] = 0;
    f = make(a,BC_SYNC,b->id,UTC,v,14,false);
    CHECK(receive(b,a,&f) == BC_REJECTED);
    v[10] = 128; v[13]=1; v[14]=255;
    f = make(a,BC_SYNC,b->id,UTC,v,15,false);
    CHECK(receive(b,a,&f) == BC_REJECTED);
    v[14]=127;
    f = make(a,BC_SYNC,b->id,UTC,v,15,false);
    CHECK(receive(b,a,&f) == BC_REJECTED);
    v[12]=4; v[13]=1; memset(v+14,0,1025);
    f = make(a,BC_SYNC,b->id,UTC,v,1039,true);
    CHECK(receive(b,a,&f) == BC_REJECTED);
    CHECK(!b->h.link[0].rate && !b->h.link[0].todo);
    CHECK(receive(b,a,&good) == BC_INCOMPLETE);
    CHECK(!bc_history_request(&a->h,&a->m,&a->l,b->id,a->sk,v,64,&f.n));
    CHECK(!f.n);
    f = make(c,0x11,b->id,UTC,empty,sizeof empty,false);
    CHECK(!remember(b,&f));
    bc_history_sent(&b->h,&b->l,a->id,42);
    f.bytes[2]=0; f.bytes[11]|=RSR;
    CHECK(receive(b,a,&f) == BC_REJECTED);
    f = make(c,BC_PUBLIC,b->id,UTC,empty,sizeof empty,false);
    CHECK(!remember(b,&f));
    f.bytes[2]=0; f.bytes[11]|=RSR;
    CHECK(receive(b,a,&f) == BC_REJECTED);
    destroy(a); destroy(b); destroy(c);
}

static frame_t part(node_t *a, bc_train_t *train, size_t i)
{
    frame_t out;
    CHECK(bc_split_part(&a->m.work,train,i,out.bytes,512,&out.n));
    return out;
}

static void fragments(void)
{
    node_t *a = create(1), *b = create(2);
    frame_t ba = announce(b,a);
    announce(a,b);
    CHECK(remember(b,&ba));
    uint8_t text[150];
    memset(text,'x',sizeof text);
    frame_t msg = make(b,BC_PUBLIC,NULL,UTC+1,text,sizeof text,false);
    CHECK(remember(b,&msg));
    bc_train_t tr;
    const uint8_t id[8] = {1};
    frame_t req = ask(a,b);
    CHECK(bc_split_init(&a->m.work,req.bytes,req.n,id,110,&tr));
    CHECK(tr.count == 2);
    frame_t lo = part(a,&tr,0), hi = part(a,&tr,1);
    lo.bytes[2]=1;
    CHECK(receive(b,a,&lo) == BC_REJECTED);
    lo.bytes[2]=0;
    CHECK(receive(b,a,&hi) == BC_INCOMPLETE);
    CHECK(receive(b,a,&hi) == BC_DUPLICATE);
    CHECK(receive(b,a,&lo) == BC_INCOMPLETE && b->h.link[0].rate);
    frame_t out;
    CHECK(transmit(b,a,&out) && out.bytes[1] == BC_ANNOUNCE);
    advance(b,20);
    CHECK(transmit(b,a,&out) && out.bytes[1] == BC_PUBLIC);
    CHECK(bc_split_init(&b->m.work,out.bytes,out.n,id,180,&tr));
    CHECK(tr.count == 2);
    lo = part(b,&tr,0); hi = part(b,&tr,1);
    CHECK(receive(a,b,&lo) == BC_REJECTED);
    bc_history_sent(&a->h,&a->l,b->id,42);
    CHECK(receive(a,b,&lo) == BC_INCOMPLETE);
    CHECK(receive(a,b,&hi) == BC_RECEIVED && view.decoded.packet.rsr && view.reassembled);
    CHECK(view.text.len == sizeof text && !memcmp(text,view.text.data,sizeof text));
    CHECK(!a->m.counts.scheduled);
    destroy(a);destroy(b);
}

static void capacity(void)
{
    node_t *a = create(1), *b = create(2);
    frame_t ba = announce(b,a);
    announce(a,b);
    CHECK(remember(b,&ba));
    uint8_t text[450];
    memset(text,'x',sizeof text);
    frame_t big = make(b,BC_PUBLIC,NULL,UTC,text,sizeof text,false);
    CHECK(!remember(b,&big));
    for (unsigned i = 1; i < BC_HISTORY_ITEMS; ++i) {
        frame_t f = make(b,BC_PUBLIC,NULL,UTC+i,text,16,false);
        CHECK(remember(b,&f));
    }
    frame_t query = ask(a,b), out;
    CHECK(receive(b,a,&query) == BC_INCOMPLETE);
    CHECK(transmit(b,a,&out));
    advance(b,20);
    CHECK(!bc_history_poll(&b->h,&b->m,&b->l,a->id,42,out.bytes,30,&out.n));
    CHECK(!out.n);
    CHECK(ask(b,a).n <= 155);
    advance(b,120100);
    CHECK(!bc_history_request(&b->h,&b->m,&b->l,a->id,b->sk,out.bytes,512,&out.n));
    b->m.bindings[0].observed_ms=b->l.now_ms;
    CHECK(ask(b,a).n == 123);
    for (size_t i=0; i<BC_HISTORY_ITEMS; ++i) CHECK(!b->h.item[i].len);
    destroy(a);destroy(b);
}

static void requester_scope(void)
{
    node_t *a = create(1), *b = create(2), *c = create(3);
    announce(a,b); announce(b,a);
    frame_t ca = announce(c,b), out;
    CHECK(remember(b,&ca));
    frame_t req = ask(a,b);
    CHECK(receive(b,a,&req) == BC_INCOMPLETE);
    b->l.allow_peer = policy;
    denied = c->pk;
    CHECK(!transmit(b,a,&out) && !b->h.item[0].len);
    denied = NULL;
    CHECK(remember(b,&ca));
    advance(a,5000); advance(b,5000);
    req = ask(a,b);
    CHECK(receive(b,a,&req) == BC_INCOMPLETE);
    denied = a->pk;
    CHECK(!transmit(b,a,&out));
    denied = NULL;
    /* A replacement received before the queued reply is never sent as
     * though it had appeared in the original diff snapshot. */
    bc_decoded_t d;
    CHECK(bc_decode(&c->m.work,ca.bytes,ca.n,&d));
    frame_t newer = make(c,BC_ANNOUNCE,NULL,UTC+1,d.data,d.len,false);
    CHECK(bc_mesh_ingest(&b->m,&b->l,newer.bytes,newer.n,&view) == BC_DISCOVERED);
    CHECK(remember(b,&newer) && !transmit(b,a,&out));
    CHECK(!remember(b,&ca));
    denied = c->pk;
    CHECK(ask(b,a).n == 123 && !b->h.item[0].len);
    denied = NULL;
    destroy(a);destroy(b);destroy(c);
}

static void parameter_bounds(void)
{
    node_t *a = create(1), *b = create(2);
    announce(a,b);
    uint8_t v[1038];
    memcpy(v,empty,sizeof empty);
    /* Each of the legal remainder widths can carry a unit delta.
     * The shortest codes may be followed by ambiguous zero fill. */
    for (unsigned p=1;p<=32;++p) {
        bc_history_clear(&b->h);
        v[3]=(uint8_t)p;
        v[10]=2;
        v[13]=(uint8_t)((1+p+7)/8);
        memset(v+14,0,v[13]);
        frame_t f = make(a,BC_SYNC,NULL,UTC,v,14+v[13],false);
        CHECK(receive(b,a,&f) == BC_INCOMPLETE);
    }
    bc_history_clear(&b->h);
    v[3]=32;
    memset(v+7,255,4);
    v[12]=4;
    v[13]=0;
    memset(v+14,255,1024);
    frame_t f = make(a,BC_SYNC,NULL,UTC,v,sizeof v,true);
    CHECK(receive(b,a,&f) == BC_REJECTED);
    v[12]=0;
    v[13]=5;
    memset(v+14,0,5);
    v[18]=1;
    f = make(a,BC_SYNC,NULL,UTC,v,19,false);
    CHECK(receive(b,a,&f) == BC_REJECTED);
    /* 32-bit wire M must bound even a 33-bit quotient contribution. */
    v[14]=128;
    v[18]=0;
    f = make(a,BC_SYNC,NULL,UTC,v,19,false);
    CHECK(receive(b,a,&f) == BC_REJECTED);
    /* Max filter size, narrow code, 4096 decoded unit deltas. */
    v[3]=1; v[12]=4; v[13]=0;
    memset(v+14,0,1024);
    f = make(a,BC_SYNC,NULL,UTC,v,sizeof v,true);
    CHECK(receive(b,a,&f) == BC_INCOMPLETE);
    destroy(a); destroy(b);
}

int main(void)
{
    CHECK(sodium_init() >= 0);
    CHECK(sizeof(bc_history_t) <= 20 * 1024);
    exchange(); filters(); invalid(); fragments(); capacity(); requester_scope(); parameter_bounds();
    printf("history: %lu checks, %zu bytes, %u entries\n", checks,
           sizeof(bc_history_t), BC_HISTORY_ITEMS);
    return 0;
}

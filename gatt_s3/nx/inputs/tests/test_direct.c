// SPDX-License-Identifier: AGPL-3.0-only
/* Simulated ATT transport. Identities are generated anew in this process.
 * The relay receives wire bytes only. No signing or Noise secrets reach it. */
#include "bc_direct.h"
#include "bc_fixture.h"
#include "bc_primitives.h"
#include "bc_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr, "direct failed at line %d\n", __LINE__); exit(1); } } while (0)

typedef struct {
    bc_mesh_t mesh;
    bc_direct_t db;
    bc_direct_cache_t cache;
    bc_direct_event_t event;
    uint8_t xsk[32], edsk[64];
    uint64_t generation;
    bool sign;
} endpoint_t;

static bc_mesh_t *bridge;
static const uint8_t relay_id[8] = {23};
static uint64_t now;
static const uint64_t utc = UINT64_C(1800000000000);
static size_t budget;
static uint32_t sequence;
static unsigned relayed, parts;

static endpoint_t *create(bool sign)
{
    endpoint_t *e = calloc(1, sizeof *e);
    uint8_t pk[32], ed[32];
    CHECK(e && bc_random32(e->xsk) && bc_x_public(e->xsk, pk));
    CHECK(crypto_sign_keypair(ed, e->edsk) == 0);
    CHECK(bc_direct_init(&e->db, pk, ed));
    sodium_memzero(ed, sizeof ed);
    sodium_memzero(pk, sizeof pk);
    e->sign = sign;
    return e;
}

static bool zeroed(const void *p, size_t n)
{
    const uint8_t *b = p;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= b[i];
    return diff == 0;
}

static void destroy(endpoint_t *e)
{
    bc_direct_clear(&e->db, &e->cache);
    bc_mesh_clear(&e->mesh);
    bc_direct_event_clear(&e->event);
    CHECK(zeroed(&e->db, sizeof e->db) && zeroed(&e->cache, sizeof e->cache));
    CHECK(zeroed(&e->mesh, sizeof e->mesh) && zeroed(&e->event, sizeof e->event));
    sodium_memzero(e, sizeof *e);
    free(e);
}

static void announce(endpoint_t *a, endpoint_t *b)
{
    const uint8_t name = 'x';
    bc_announce_t value = {.nickname = {&name, 1}, .noise_public_key = {a->db.local, 32},
                          .signing_public_key = {a->db.signing, 32}};
    uint8_t payload[128], raw[256], signature[64];
    size_t n, len;
    CHECK(bc_announce_encode(&value, payload, sizeof payload, &n));
    bc_packet_t p = {.version = 1, .type = BC_ANNOUNCE, .ttl = 7, .timestamp = utc + now,
                     .sender = a->db.fingerprint, .wire_payload = payload, .wire_len = n};
    CHECK(bc_sign(&a->mesh.work, &p, a->edsk, signature));
    p.signature = signature;
    CHECK(bc_encode(&p, false, raw, sizeof raw, &len));
    bc_link_t l = {.self = b->db.fingerprint, .links = 1, .ingress = 1,
                   .now_ms = now, .utc_ms = utc + now};
    bc_rx_t rx;
    CHECK(bc_mesh_ingest(&b->mesh, &l, raw, len, &rx) == BC_DISCOVERED);
    if (bridge) {
        l.self = relay_id;
        CHECK(bc_mesh_ingest(bridge, &l, raw, len, &rx) == BC_DISCOVERED);
    }
    sodium_memzero(raw, sizeof raw);
    sodium_memzero(payload, sizeof payload);
}

/* Android-style optional signature over the canonical preimage. Use the
 * legacy padding target, with no tail for differences above 255. */
static void add_signature(endpoint_t *e, bc_direct_frame_t *frame)
{
    bc_decoded_t d;
    uint8_t signature[64];
    bc_direct_frame_t signed_frame = {0};
    CHECK(bc_decode(&e->mesh.work, frame->bytes, frame->len, &d) && !d.packet.signature);
    CHECK(bc_sign(&e->mesh.work, &d.packet, e->edsk, signature));
    d.packet.signature = signature;
    CHECK(bc_encode(&d.packet, false, signed_frame.bytes, sizeof signed_frame.bytes,
                    &signed_frame.len));
    size_t n = signed_frame.len, pad = bc_padding_target(n, true) - n;
    if (pad && pad <= 255) {
        CHECK(n + pad <= sizeof signed_frame.bytes);
        memset(signed_frame.bytes + n, (int)pad, pad);
        signed_frame.len += pad;
    }
    *frame = signed_frame;
}

static bc_direct_result_t hop(endpoint_t *b, const uint8_t *raw, size_t n)
{
    CHECK(n <= budget);
    bc_link_t l = {.links = 3, .ingress = 1, .central = 2, .self = relay_id,
                   .direct = 2, .relay = true, .allow_direct_relay = true,
                   .allow_fragment_relay = true, .now_ms = now, .utc_ms = utc + now};
    uint8_t attr[BC_LINK_VALUE_MAX];
    if (bridge) {
        bc_rx_t v;
        CHECK(bc_mesh_ingest(bridge, &l, raw, n, &v) == BC_TRANSIT);
        CHECK(!v.decoded.data && !v.text.data && !v.announce.nickname.data);
        CHECK(bc_mesh_ingest(bridge, &l, raw, n, &v) == BC_DUPLICATE);
        uint32_t mask = 0;
        size_t written;
        now += 80;
        CHECK(bc_mesh_poll(bridge, now, 3, attr, sizeof attr, &written, &mask));
        CHECK(written == n && mask == 2 && attr[2] == 6);
        CHECK(!memcmp(attr, raw, 2) && !memcmp(attr + 3, raw + 3, n - 3));
        raw = attr;
        ++relayed;
    }
    bc_link_t sink = {.links = 1, .ingress = 1, .self = b->db.fingerprint,
                      .now_ms = now, .utc_ms = utc + now};
    return bc_direct_receive(&b->db, &b->cache, &b->mesh, &sink, raw, n, b->xsk, &b->event);
}

static bc_direct_result_t transfer(endpoint_t *a, endpoint_t *b, bc_direct_frame_t frame)
{
    CHECK(frame.len && frame.len <= sizeof frame.bytes);
    if (a->sign) add_signature(a, &frame);
    if (frame.len <= budget) return hop(b, frame.bytes, frame.len);
    bc_train_t train;
    uint8_t id[8] = {0}, attr[BC_LINK_VALUE_MAX];
    ++sequence;
    memcpy(id, &sequence, sizeof sequence);
    CHECK(bc_split_init(&a->mesh.work, frame.bytes, frame.len, id, budget, &train));
    CHECK(train.count >= 2 && train.count <= BC_FRAG_MAX_COUNT);
    bc_direct_result_t result = BC_DIRECT_DROP;
    for (size_t i = train.count; i-- > 0;) {
        size_t n = 0;
        CHECK(bc_split_part(&a->mesh.work, &train, i, attr, sizeof attr, &n));
        result = hop(b, attr, n);
        if (i) CHECK(result == BC_DIRECT_PART);
        ++parts;
    }
    return result;
}

static void establish(endpoint_t *a, endpoint_t *b)
{
    bc_direct_frame_t first;
    CHECK(bc_direct_begin(&a->db, &a->mesh, b->db.fingerprint, a->xsk, now, utc + now, &first));
    CHECK(first.len == 256 && first.bytes[1] == BC_HANDSHAKE);
    CHECK(transfer(a, b, first) == BC_DIRECT_REPLY);
    CHECK(b->event.response.len == 256 && !b->event.proof.len);
    CHECK(transfer(b, a, b->event.response) == BC_DIRECT_READY);
    CHECK(a->event.response.len == 256 && a->event.proof.len == 256);
    a->generation = a->event.generation;
    CHECK(transfer(a, b, a->event.response) == BC_DIRECT_READY);
    CHECK(!b->event.response.len && b->event.proof.len == 256);
    b->generation = b->event.generation;
    CHECK(bc_direct_matches(&a->db, a->event.fingerprint, a->generation, b->db.fingerprint));
    CHECK(bc_direct_matches(&b->db, b->event.fingerprint, b->generation, a->db.fingerprint));
    uint8_t wrong[32];
    memcpy(wrong, b->db.fingerprint, 32);
    wrong[31] ^= 0x80;
    CHECK(!bc_direct_matches(&a->db, b->db.fingerprint, a->generation, wrong));
    CHECK(!bc_direct_has_signing_proof(&a->db, b->db.fingerprint, a->generation));
    CHECK(!bc_direct_has_signing_proof(&b->db, a->db.fingerprint, b->generation));
    bc_direct_frame_t state_a = a->event.proof, state_b = b->event.proof;
    CHECK(transfer(a, b, state_a) == BC_DIRECT_STATE);
    CHECK(b->event.item.capabilities == 0 && b->event.proof.len == 256);
    CHECK(transfer(b, a, state_b) == BC_DIRECT_STATE);
    CHECK(a->event.item.capabilities == 0 && a->event.proof.len == 256);
    CHECK(bc_direct_has_signing_proof(&a->db, b->db.fingerprint, a->generation));
    CHECK(bc_direct_has_signing_proof(&b->db, a->db.fingerprint, b->generation));
    CHECK(!bc_direct_has_signing_proof(&b->db, a->db.fingerprint, b->generation + 1));
    bc_direct_frame_t echo_a = a->event.proof, echo_b = b->event.proof;
    CHECK(transfer(a, b, echo_a) == BC_DIRECT_STATE && !b->event.proof.len);
    CHECK(transfer(b, a, echo_b) == BC_DIRECT_STATE && !a->event.proof.len);
}

static void private_train(endpoint_t *a, endpoint_t *b)
{
    char text[NX_PRIVATE+1];
    nx_fixture(text,NULL,NX_PRIVATE);
    uint32_t hash=2166136261u;
    for (unsigned i=0;i<NX_PRIVATE;++i) hash=(hash^(unsigned char)text[i])*16777619u;
    CHECK(hash==1331238627u);
    uint8_t id[36]={1};
    memset(id,'1',sizeof id);
    bc_private_t item={.type=BC_PRIVATE_MESSAGE,.message_id={id,sizeof id},
                       .text={(uint8_t *)text,NX_PRIVATE}};
    bc_direct_frame_t f;
    size_t saved=budget;
    unsigned before=parts;
    budget=NX_TEST_CAP;
    CHECK(bc_direct_send(&a->db,b->db.fingerprint,a->generation,&item,now,utc+now,&f));
    CHECK(f.len>budget && transfer(a,b,f)==BC_DIRECT_TEXT);
    CHECK(b->event.item.text.len==NX_PRIVATE && nx_fixture(NULL,b->event.item.text.data,NX_PRIVATE));
    CHECK(parts-before>=2);
    printf("private train raw=%u sealed=%zu cap=%zu fragments=%u\n",NX_PRIVATE,f.len,budget,parts-before);
    budget=saved;
    bc_private_t ack={.type=BC_PRIVATE_DELIVERED,.message_id={id,sizeof id}};
    CHECK(bc_direct_send(&b->db,a->db.fingerprint,b->generation,&ack,now,utc+now,&f));
    CHECK(transfer(b,a,f)==BC_DIRECT_DELIVERED);
    CHECK(a->event.item.message_id.len==sizeof id && !memcmp(a->event.item.message_id.data,id,sizeof id));
}

static void conversation(endpoint_t *a, endpoint_t *b)
{
    uint8_t text[255], id[255];
    memset(text, 'x', sizeof text);
    memset(id, 'y', sizeof id);
    bc_private_t item = { .type = BC_PRIVATE_MESSAGE, .message_id = {id, sizeof id},
                          .text = {text, sizeof text} };
    bc_direct_frame_t f;
    CHECK(bc_direct_send(&a->db, b->db.fingerprint, a->generation, &item, now, utc + now, &f));
    CHECK(f.len == 768);
    CHECK(transfer(a, b, f) == BC_DIRECT_TEXT);
    CHECK(b->event.item.text.len == sizeof text && b->event.item.message_id.len == sizeof id);
    CHECK(!memcmp(b->event.item.text.data, text, sizeof text));
    CHECK(!memcmp(b->event.item.message_id.data, id, sizeof id));
    for (unsigned i = 0; i < 2; ++i) {
        bc_private_t receipt = {.type = i ? BC_PRIVATE_READ : BC_PRIVATE_DELIVERED,
                                .message_id = {id, sizeof id}};
        CHECK(bc_direct_send(&b->db, a->db.fingerprint, b->generation, &receipt, now, utc + now, &f));
        CHECK(transfer(b, a, f) == (i ? BC_DIRECT_READ : BC_DIRECT_DELIVERED));
        CHECK(a->event.item.message_id.len == sizeof id &&
              !memcmp(a->event.item.message_id.data, id, sizeof id));
    }
}

static void bad_frames(endpoint_t *a, endpoint_t *b)
{
    uint8_t value = 'A';
    bc_private_t msg = {.type = BC_PRIVATE_MESSAGE, .message_id = {&value, 1},
                        .text = {&value, 1}};
    bc_direct_frame_t f;
    CHECK(bc_direct_send(&a->db, b->db.fingerprint, a->generation, &msg, now, utc + now, &f));
    CHECK(f.len == 256);
    b->cache.next = SIZE_MAX;
    CHECK(hop(b, f.bytes, f.len) == BC_DIRECT_DROP && zeroed(&b->event, sizeof b->event));
    b->cache.next = 0;
    for (size_t i = 0; i < 4; ++i) {
        bc_direct_frame_t bad = f;
        const size_t offsets[4] = {14, 22, 30, 34};
        bad.bytes[offsets[i]] ^= 1;
        CHECK(hop(b, bad.bytes, bad.len) == BC_DIRECT_DROP);
        CHECK(zeroed(&b->event, sizeof b->event));
    }
    bc_direct_frame_t signed_f = f;
    add_signature(a, &signed_f);
    bc_decoded_t d;
    CHECK(bc_decode(&a->mesh.work, signed_f.bytes, signed_f.len, &d));
    size_t off = (size_t)(d.packet.signature - signed_f.bytes);
    signed_f.bytes[off] ^= 1;
    CHECK(hop(b, signed_f.bytes, signed_f.len) == BC_DIRECT_DROP);
    CHECK(zeroed(&b->event, sizeof b->event));
    signed_f.bytes[off] ^= 1;
    CHECK(hop(b, signed_f.bytes, signed_f.len) == BC_DIRECT_TEXT);
    CHECK(hop(b, f.bytes, f.len) == BC_DIRECT_DROP);
    CHECK(zeroed(&b->event, sizeof b->event));
}

static void simulate(bool relay, size_t mtu_value)
{
    now = 100;
    budget = mtu_value;
    endpoint_t *a = create(false), *b = create(true);
    if (relay) {
        bridge = calloc(1, sizeof *bridge);
        CHECK(bridge);
    }
    announce(a, b);
    announce(b, a);
    establish(a, b);
    if (!relay && budget==512) private_train(a,b);
    conversation(a, b);
    conversation(b, a);
    if (!relay && budget == 512) bad_frames(a, b);
    if (relay) {
        CHECK(bridge->counts.messages == 0 && bridge->counts.transit == bridge->counts.emitted);
        CHECK(!bridge->counts.queue_full && bridge->counts.emitted > 0);
        bc_mesh_clear(bridge);
        free(bridge);
        bridge = NULL;
    }
    destroy(a);
    destroy(b);
}

int main(void)
{
    CHECK(sodium_init() >= 0);
    simulate(false, 512);
    simulate(false, 244);
    simulate(true, 244);
    simulate(true, 512);
    printf("direct: %lu checks, 4 paths, %u fragments, %u intermediate emissions\n",
           checks, parts, relayed);
    return 0;
}

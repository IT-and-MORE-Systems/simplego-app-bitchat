// SPDX-License-Identifier: AGPL-3.0-only
/* Exercise the exact private queue and ATT submission code without exposing
 * test-only switches in the production object. Only synthetic frames leave
 * the queue. The simulated radio never uses devices or network sockets. */
#include <stdio.h>
#include <stdlib.h>
#include "../../components/simplego_bitchat/service/bc_worker.c"

static size_t tx_checks;
#define EXPECT(cond) do { ++tx_checks; if (!(cond)) { \
    fprintf(stderr, "tx failed at line %d\n", __LINE__); exit(1); } } while (0)

static struct {
    bc_run_t *s;
    bool stop, pressure, retry_exact;
    size_t accepted[BC_RADIO_LINKS], calls, sent, failed, delivered, read;
    uint8_t last[BC_LINK_VALUE_MAX];
    size_t len;
    bc_tx_result_t results[BC_RADIO_LINKS];
} test_state;

bool bc_quitting(void) { return test_state.stop; }
bool bc_pressure(void) { return test_state.pressure; }

bc_tx_result_t bc_radio_post(bc_radio_t *radio, unsigned slot, uint32_t generation,
                             const uint8_t *raw, size_t len, unsigned tag)
{
    (void)tag;
    bc_run_t *s = test_state.s;
    EXPECT(radio == &s->radio && !test_state.stop);
    EXPECT(slot < BC_RADIO_LINKS && s->view.link[slot].generation == generation);
    EXPECT(raw && len >= 22 && len <= s->view.link[slot].budget && len <= BC_LINK_VALUE_MAX);
    if (test_state.retry_exact) {
        EXPECT(test_state.len == len && sodium_memcmp(raw, test_state.last, len) == 0);
        test_state.retry_exact = false;
    }
    memcpy(test_state.last, raw, len);
    test_state.len = len;
    ++test_state.calls;
    if (test_state.results[slot] == BC_TX_OK) ++test_state.accepted[slot];
    return test_state.results[slot];
}

static void tx_notice(uint64_t id, sgbc_delivery_t status)
{
    EXPECT(id > 0);
    if (status == SGBC_SENT) ++test_state.sent;
    else if (status == SGBC_DELIVERED) ++test_state.delivered;
    else if (status == SGBC_READ) ++test_state.read;
    else {
        EXPECT(status == SGBC_FAILED);
        ++test_state.failed;
    }
}

static void tx_fixture(bc_run_t *s)
{
    static const sgbc_host_t host = {.on_delivery = tx_notice};
    sodium_memzero(&test_state, sizeof test_state);
    test_state.s = s;
    sodium_memzero(s, sizeof *s);
    s->h = &host;
    s->db = calloc(1, sizeof *s->db);
    EXPECT(s->db);
    s->now = 2000;
    s->utc = UINT64_C(1800000000000);
    s->links = s->writable = (1u << BC_RADIO_LINKS) - 1u;
    for (unsigned i = 0; i < BC_RADIO_LINKS; ++i) {
        s->view.link[i] = (bc_radio_link_t){.generation = i + 1, .budget = 244};
        s->neighbors[i].id[0] = (uint8_t)(i + 1u);
        s->neighbors[i].identified = true;
    }
}

static void tx_done(bc_run_t *s)
{
    EXPECT(!s->count);
    /* Each dequeued element must be erased even on failure. */
    unsigned any = 0;
    const unsigned char *p = (const unsigned char *)s->out;
    for (size_t i = 0; i < sizeof s->out; ++i) any |= p[i];
    EXPECT(!any);
    sodium_memzero(s->db, sizeof *s->db);
    free(s->db);
    sodium_memzero(s, sizeof *s);
    sodium_memzero(&test_state, sizeof test_state);
}

static size_t tx_frame(bc_run_t *s, size_t text_len)
{
    uint8_t payload[SGBC_PUBLIC_MAX], signature[64] = {0};
    EXPECT(text_len <= sizeof payload);
    memset(payload, 'z', text_len);
    bc_packet_t p = {.version = 1, .type = BC_PUBLIC, .ttl = 7, .timestamp = s->utc,
                     .sender = s->db->fingerprint, .signature = signature,
                     .wire_payload = payload, .wire_len = text_len};
    size_t len = 0;
    EXPECT(bc_encode(&p, false, s->wire, sizeof s->wire, &len));
    return len;
}

static void tx_timeouts(bc_run_t *s)
{
    tx_fixture(s);
    size_t n = tx_frame(s, 1);
    EXPECT(!queue(s, s->wire, n, 0, OWN, 0));
    EXPECT(!queue(s, s->wire, 0, 1, OWN, 0));
    EXPECT(!queue(s, s->wire, BC_OUT_MAX+1, 1, OWN, 0));
    test_state.stop = true;
    EXPECT(!queue(s, s->wire, n, 1, OWN, 0));
    test_state.stop = false;
    EXPECT(queue(s, s->wire, n, 1, OWN, 1));
    s->receipts[0].phase = SUBMITTING;
    s->receipts[0].id = 1;
    test_state.results[0] = BC_TX_BUSY;
    drain(s);
    EXPECT(!test_state.sent && !test_state.failed && s->count == 1);
    s->now = s->out[s->head].expires - 1;
    test_state.retry_exact = true;
    drain(s);
    EXPECT(test_state.calls == 2 && !test_state.sent);
    ++s->now;
    drain(s);
    EXPECT(test_state.calls == 2 && test_state.failed == 1 && !s->receipts[0].id);
    EXPECT(queue(s, s->wire, n, 1, OWN, 2));
    ++s->view.link[0].generation;
    drain(s);
    EXPECT(test_state.calls == 2 && test_state.failed == 2);
    EXPECT(queue(s, s->wire, n, 1, OWN, 3));
    s->view.link[0].budget = 0;
    drain(s);
    EXPECT(test_state.calls == 2 && test_state.failed == 3);
    tx_done(s);
}

static void tx_fanout(bc_run_t *s)
{
    tx_fixture(s);
    size_t n = tx_frame(s, 20);
    s->receipts[2].id = 1;
    s->receipts[2].phase = SUBMITTING;
    EXPECT(queue(s, s->wire, n, 7, OWN, 1));
    test_state.results[0] = BC_TX_DROP;
    test_state.results[2] = BC_TX_BUSY;
    drain(s);
    EXPECT(test_state.calls == 3 && test_state.sent == 1 && !test_state.failed);
    EXPECT(s->stats.messages_sent == 1 && s->stats.packets_out == 1);
    EXPECT(s->receipts[2].phase == AWAIT_ACK && s->receipts[2].until > s->now);
    /* Simulate an encrypted receipt before the final link has room. */
    s->receipts[2].phase = ACKED;
    s->now = s->out[s->head].expires;
    drain(s);
    EXPECT(test_state.sent == 1 && !test_state.failed && s->receipts[2].phase == ACKED);
    test_state.results[0] = test_state.results[2] = BC_TX_OK;
    EXPECT(queue(s, s->wire, n, 7, OWN, 2));
    drain(s);
    EXPECT(test_state.sent == 2 && s->stats.packets_out == 4 && s->stats.messages_sent == 2);
    tx_done(s);
}

static void tx_split(bc_run_t *s)
{
    tx_fixture(s);
    size_t n = tx_frame(s, SGBC_PUBLIC_MAX);
    EXPECT(n == BC_OUT_MAX);
    EXPECT(queue(s, s->wire, n, 1, OWN, 1));
    test_state.results[0] = BC_TX_BUSY;
    drain(s);
    EXPECT(test_state.calls == 1 && !test_state.sent && s->out[s->head].part == 0);
    test_state.retry_exact = true;
    test_state.results[0] = BC_TX_OK;
    size_t total = s->out[s->head].train.count, consumed = 0;
    EXPECT(total >= 2 && total <= BC_FRAG_MAX_COUNT);
    for (size_t i = 0; i < total; ++i) {
        EXPECT(!test_state.sent && !test_state.failed);
        drain(s);
        EXPECT(test_state.accepted[0] == i+1);
        bc_decoded_t d;
        bc_frag_view_t f;
        EXPECT(bc_decode(&s->mesh.work, test_state.last, test_state.len, &d));
        EXPECT(d.packet.type == BC_FRAGMENT && bc_frag_parse(d.data, d.len, &f));
        EXPECT(f.total == total && f.index == i && f.len <= n-consumed);
        EXPECT(sodium_memcmp(s->wire + consumed, f.data, f.len) == 0);
        consumed += f.len;
        if (i + 1 < total) {
            drain(s);
            EXPECT(test_state.accepted[0] == i+1);
            s->now = s->pace;
        }
    }
    EXPECT(consumed == n && test_state.sent == 1 && !test_state.failed);
    EXPECT(queue(s, s->wire, n, 1, OWN, 2));
    drain(s);
    s->now = s->pace;
    s->view.link[0].budget = 64;
    drain(s);
    EXPECT(test_state.failed == 1 && test_state.accepted[0] == total + 1);
    EXPECT(queue(s, s->wire, n, 1, OWN, 3));
    drain(s);
    s->now = s->pace;
    ++s->view.link[0].generation;
    drain(s);
    EXPECT(test_state.failed == 2 && test_state.accepted[0] == total + 2);
    /* Relaying over a smaller link must never nest fragments. */
    EXPECT(queue(s, s->wire, n, 1, TRANSIT, 0));
    drain(s);
    EXPECT(!s->stats.packets_relayed && test_state.accepted[0] == total + 2);
    tx_done(s);
}

/* During a fragmented send poll_links can remove a target before drain
 * resumes. A surviving target owns a new ATT budget and must receive the
 * entire original frame, never a suffix of the abandoned train. */
static void tx_link_change(bc_run_t *s)
{
    tx_fixture(s);
    s->view.link[1].budget = 512;
    size_t n = tx_frame(s, 214);
    EXPECT(n == 300 && queue(s, s->wire, n, 3, OWN, 1));
    drain(s);
    EXPECT(test_state.accepted[0] == 1 && !test_state.sent);
    EXPECT(s->out[s->head].part == 1);
    s->out[s->head].targets &= ~1u;
    s->now = s->pace;
    drain(s);
    EXPECT(test_state.accepted[1] == 1 && test_state.sent == 1 && !test_state.failed);
    EXPECT(test_state.len == n && sodium_memcmp(test_state.last, s->wire, n) == 0);
    tx_done(s);
}

static void tx_limits(bc_run_t *s)
{
    tx_fixture(s);
    size_t n = tx_frame(s, 4);
    for (unsigned i = 0; i < BC_TX_DEPTH-4; ++i)
        EXPECT(queue(s, s->wire, n, 1, TRANSIT, 0));
    EXPECT(!queue(s, s->wire, n, 1, TRANSIT, 0));
    for (unsigned i = 0; i < 4; ++i) EXPECT(queue(s, s->wire, n, 1, OWN, i + 1));
    EXPECT(!queue(s, s->wire, n, 1, OWN, 5));
    EXPECT(s->stats.queue_full == 2);
    s->pressure = true;
    for (unsigned i = 0; i < BC_TX_DEPTH && s->count; ++i) drain(s);
    EXPECT(!s->count && test_state.sent == 4 && test_state.calls == 4);
    EXPECT(!s->stats.packets_relayed);
    s->pressure = false;
    /* Pressure can change between the top of a poll and a radio submission. */
    EXPECT(queue(s, s->wire, n, 1, TRANSIT, 0));
    test_state.pressure = true;
    drain(s);
    EXPECT(!s->stats.packets_relayed && test_state.calls == 4);
    test_state.pressure = false;
    for (unsigned i = 0; i < BC_TX_DEPTH * 3u; ++i) {
        EXPECT(queue(s, s->wire, n, 1, TRANSIT, 0));
        drain(s);
        EXPECT(s->stats.packets_relayed == i+1);
    }
    tx_done(s);
}

static void tx_sync_window(bc_run_t *s)
{
    tx_fixture(s);
    size_t n = tx_frame(s, 10);
    /* Contents are immaterial here, the real sync parser has its own suite. */
    EXPECT(queue(s, s->wire, n, 1, SYNC_REQUEST, 0));
    drain(s);
    EXPECT(!test_state.calls && !s->history.link[0].open);
    s->history_enabled = true;
    EXPECT(queue(s, s->wire, n, 1, SYNC_REQUEST, 0));
    s->neighbors[0].identified = false;
    drain(s);
    EXPECT(!test_state.calls && !s->history.link[0].open);
    s->neighbors[0].identified = true;
    EXPECT(queue(s, s->wire, n, 1, SYNC_REQUEST, 0));
    test_state.results[0] = BC_TX_BUSY;
    drain(s);
    EXPECT(test_state.calls == 1 && !s->history.link[0].open);
    test_state.results[0] = BC_TX_OK;
    drain(s);
    EXPECT(test_state.calls == 2 && s->history.link[0].open);
    EXPECT(s->history.link[0].generation == s->view.link[0].generation);
    EXPECT(!test_state.sent && !test_state.failed);
    tx_done(s);
}

/* These are candidate receipts after Noise decryption. Confirm no mismatch
 * can transfer an acknowledgement to another peer, generation or send. */
static void tx_receipt_scope(bc_run_t *s)
{
    tx_fixture(s);
    uint8_t id[BC_UUID];
    bc_direct_event_t *e = &s->event;
    bc_receipt_t *r = s->receipts;
    memset(id, '0', sizeof id);
    memcpy(r->uuid, id, sizeof id);
    memset(r->peer, 1, sizeof r->peer);
    r->id = 1;
    e->generation = r->generation = 2;
    e->item.message_id = (bc_text_t){ .data = id, .len = BC_UUID };
    memcpy(e->fingerprint, r->peer, sizeof r->peer);
    r->phase = SUBMITTING;
    r->until = s->now + 10;
    receipt(s, false);
    r->phase = AWAIT_ACK;
    e->generation++;
    receipt(s, false);
    e->generation--;
    e->fingerprint[31] ^= 1;
    receipt(s, false);
    e->fingerprint[31] ^= 1;
    id[BC_UUID-1] ^= 1;
    receipt(s, true);
    id[BC_UUID-1] ^= 1;
    --e->item.message_id.len;
    receipt(s, true);
    ++e->item.message_id.len;
    r->until = s->now;
    receipt(s, false);
    EXPECT(!test_state.delivered && !test_state.read && r->phase == AWAIT_ACK);
    EXPECT(s->stats.packets_dropped == 6);

    ++r->until;
    receipt(s, false);
    EXPECT(test_state.delivered == 1 && r->phase == ACKED);
    receipt(s, false);
    EXPECT(test_state.delivered == 1 && !test_state.read);
    receipt(s, true);
    EXPECT(test_state.read == 1 && !r->id);
    receipt(s, true);
    EXPECT(test_state.read == 1 && s->stats.packets_dropped == 8);
    sodium_memzero(id, sizeof id);
    tx_done(s);
}

static uint8_t test_key[64];
bool bc_loan_key(bc_run_t *s, uint8_t *x, uint8_t *signing)
{
    EXPECT(s && !x && signing);
    memcpy(signing,test_key,64);
    return true;
}

/* Reconstruct the short v1 signing input without using the component codec. */
static void check_android_short(const bc_tx_t *q, unsigned type, uint64_t expected,
                                const uint8_t *signing, const uint8_t *noise)
{
    const uint8_t *w = q->raw;
    EXPECT(q->len == (type==1 ? 159u : 90u));
    EXPECT(w[0]==1 && w[1]==type && w[2]==7 && w[11]==2 && !w[12]);
    EXPECT(w[13]==q->len-86);
    uint64_t stamp=0;
    for (unsigned j=3;j<11;++j) stamp=stamp*256+w[j];
    EXPECT(stamp==expected && stamp==bc_stamp_read(type==2));
    uint8_t hash[32];
    EXPECT(!crypto_hash_sha256(hash,noise,32) && !memcmp(hash,w+14,8));
    if (type==1) {
        EXPECT(w[22]==1 && w[23]==3 && !memcmp(w+24,"Lab",3));
        EXPECT(w[27]==2 && w[28]==32 && !memcmp(w+29,noise,32));
        EXPECT(w[61]==3 && w[62]==32 && !memcmp(w+63,signing,32));
    }
    uint8_t canonical[256];
    const size_t n=q->len-64;
    memcpy(canonical,w,n);
    canonical[2]=canonical[11]=0;
    memset(canonical+n,256-n,256-n);
    EXPECT(!crypto_sign_verify_detached(w+n,canonical,256,signing));
    canonical[24]^=1;
    EXPECT(crypto_sign_verify_detached(w+n,canonical,256,signing)!=0);
}

static void signed_order(bc_run_t *s)
{
    tx_fixture(s);
    bc_diag_reset();
    s->nickname="Lab";
    memset(s->db->local,42,32);
    EXPECT(!crypto_sign_keypair(s->db->signing,test_key));
    EXPECT(!crypto_hash_sha256(s->db->fingerprint,s->db->local,32));
    announce(s);
    EXPECT(s->count==1 && !s->fatal);
    const uint8_t data[4]={'A','A','A','A'};
    EXPECT(publish(s,BC_PUBLIC,data,4,s->writable,1));
    EXPECT(s->count==2 && bc_metrics[D_verify_ann]==1 && bc_metrics[D_verify_pub]==1);
    check_android_short(&s->out[0],1,s->utc,s->db->signing,s->db->local);
    check_android_short(&s->out[1],2,s->utc+1,s->db->signing,s->db->local);
    sodium_memzero(test_key,sizeof test_key);
    sodium_memzero(s->out,sizeof s->out);
    s->count=0;
    tx_done(s);
}

bool bc_radio_poll(bc_radio_t *radio, bc_radio_view_t *view)
{
    (void)radio;
    *view=(bc_radio_view_t){.ready=true};
    return true;
}
bool bc_take_command(bc_run_t *s)
{
    if (!s->io.size) return false;
    s->command.id=101;
    --s->io.size;
    return true;
}

static void test_interrupt(bc_run_t *s)
{
    tx_fixture(s);
    bc_diag_reset();
    s->db->slots[0].generation=13;
    s->receipts[0]=(bc_receipt_t){.phase=WAIT_SESSION,.id=1};
    s->receipts[1]=(bc_receipt_t){.phase=AWAIT_ACK,.id=2};
    s->receipts[2]=(bc_receipt_t){.phase=ACKED,.id=3};
    s->receipts[3]=(bc_receipt_t){.phase=SUBMITTING,.id=4};
    s->io.size=1;
    EXPECT(queue(s,(const uint8_t *)"xx",2,1,OWN,4));
    EXPECT(poll_links(s) && !s->db->slots[0].generation);
    drain(s);
    EXPECT(test_state.failed==4 && !test_state.calls && !s->io.size);
    EXPECT(nx_metrics[NX_sessions]==1 && nx_metrics[NX_interrupted]==3);
    for (unsigned i=0;i<4;i++) EXPECT(!s->receipts[i].id);
    EXPECT(poll_links(s) && test_state.failed==4 && nx_metrics[NX_lost]==1);
    tx_done(s);
}

static void test_train(bc_run_t *s, unsigned budget)
{
    tx_fixture(s);
    bc_diag_reset();
    s->nickname="Lab";
    memset(s->db->local,42,32);
    EXPECT(!crypto_sign_keypair(s->db->signing,test_key));
    EXPECT(!crypto_hash_sha256(s->db->fingerprint,s->db->local,32));
    bc_mesh_t *rx=calloc(1,sizeof *rx);
    EXPECT(rx);
    uint8_t self[8]={7};
    bc_link_t l={.now_ms=s->now,.utc_ms=s->utc,.links=1,.ingress=1,.self=self};
    bc_rx_t r={0};
    s->view.link[0].budget=budget;
    announce(s);
    EXPECT(s->count==1);
    EXPECT(bc_mesh_ingest(rx,&l,s->out[0].raw,s->out[0].len,&r)==BC_DISCOVERED);
    pop(s);
    char data[NX_PUBLIC+1];
    nx_fixture(data,NULL,NX_PUBLIC);
    uint32_t hash=2166136261u;
    for (unsigned i=0;i<NX_PUBLIC;++i) hash=(hash^(unsigned char)data[i])*16777619u;
    EXPECT(hash==1917048795u);
    EXPECT(publish(s,BC_PUBLIC,(const uint8_t *)data,NX_PUBLIC,1,1));
    size_t wire=s->out[s->head].len;
    EXPECT(wire>budget && wire<NX_PUBLIC && nx_metrics[NX_compressed]);
    while (s->count) {
        size_t count=test_state.calls;
        s->now+=50;
        drain(s);
        EXPECT(test_state.calls==count+1);
        bc_rx_status_t status=bc_mesh_ingest(rx,&l,test_state.last,test_state.len,&r);
        EXPECT(status==(s->count ? BC_INCOMPLETE : BC_RECEIVED));
    }
    EXPECT(r.reassembled && r.decoded.packet.compressed && r.text.len==NX_PUBLIC);
    EXPECT(nx_fixture(NULL,r.text.data,r.text.len));
    EXPECT(bc_mesh_ingest(rx,&l,test_state.last,test_state.len,&r)==BC_DUPLICATE);
    EXPECT(nx_metrics[NX_wire]==wire && nx_metrics[NX_budget]==budget);
    EXPECT(nx_metrics[NX_parts]==test_state.calls && nx_metrics[NX_submitted]==test_state.calls);
    printf("train raw=%u encoded=%zu budget=%u fragments=%zu\n",NX_PUBLIC,wire,budget,test_state.calls);
    for (unsigned i=240;i<NX_PUBLIC;++i) data[i]=data[i%240];
    bc_packet_t p={.version=1,.type=BC_PUBLIC};
    EXPECT(bc_prepare(&s->mesh.work,&p,(const uint8_t *)data,NX_PUBLIC,true));
    EXPECT(p.compressed && p.wire_len+86<512);
    free(rx);
    sodium_memzero(test_key,sizeof test_key);
    tx_done(s);
}

int main(void)
{
    EXPECT(sodium_init() >= 0);
    bc_run_t *s = calloc(1, sizeof *s);
    EXPECT(s);
    test_train(s,512);
    test_train(s,244);
    test_interrupt(s);
    signed_order(s);
    tx_timeouts(s);
    tx_fanout(s);
    tx_split(s);
    tx_link_change(s);
    tx_limits(s);
    tx_sync_window(s);
    bc_diag_reset();
    tx_receipt_scope(s);
    EXPECT(pv_metrics[PV_ack_unmatched] && pv_metrics[PV_ack_received] == 1);
    EXPECT(pv_metrics[PV_read_received] == 1);
    tx_fixture(s);
    s->out[0].delivery_ack = true;
    s->count = 1;
    drain(s);
    EXPECT(pv_metrics[PV_ack_worker_fail] == 1 && s->count == 0);
    tx_done(s);
    free(s);
    printf("tx: %zu checks, 11 groups\n", tx_checks);
    return 0;
}

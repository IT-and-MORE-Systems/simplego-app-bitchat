// Worker path with one fake radio link. No application or USB calls.
#define main tx_reference_main
#include "tx_lab.inc"
#undef main
static void exercise_worker(endpoint_t *a,endpoint_t *b){
    bc_run_t *s=calloc(1,sizeof *s);
    CHECK(s);
    tx_fixture(s);
    s->links=s->writable=1;
    s->view.link[0].budget=512;
    s->now=now;s->utc=utc+now;
    *s->db=a->db;s->mesh=a->mesh;
    sodium_memzero(&a->db,sizeof a->db);sodium_memzero(&a->mesh,sizeof a->mesh);
    memcpy(test_key,a->edsk,64);
    pm_binding.io=host;
    memcpy(pm_binding.peer,b->db.fingerprint,32);
    bc_session_t *p=session(s,pm_binding.peer);
    CHECK(p);
    p->peer_state=false;p->born=s->now;
    pm_binding.pending=PM_JPEG;
    media_pump(s);
    CHECK(pm_binding.state==2 && !test_state.calls);
    s->now+=5000;
    media_pump(s);
    CHECK(pm_binding.state==5&&!s->media.kind&&!test_state.calls);
    p->peer_state=true;p->media_caps=0;
    pm_binding.pending=PM_NOTE;media_pump(s);
    CHECK(pm_binding.state==5&&!test_state.calls);
    p->media_caps=PM_BIT;
    pm_binding.pending=PM_JPEG;
    media_pump(s);
    CHECK(test_state.calls==1&&s->media.plan.index==1);
    pm_binding.cancel=1;
    media_pump(s);
    CHECK(pm_binding.state==6 && zeroed(&s->media,sizeof s->media));
    unsigned start=received;
    test_state.results[0]=BC_TX_BUSY;
    pm_binding.pending=PM_NOTE;s->now+=100;media_pump(s);
    CHECK(s->media.plan.index==0&&s->media.plan.size>512);
    test_state.results[0]=BC_TX_OK;
    for(unsigned i=0;i<32&&s->media.kind;i++){
        now=s->now+=25;
        media_pump(s);
        CHECK(test_state.last[1]==BC_FRAGMENT);
        CHECK(hop(b,test_state.last,test_state.len)==(s->media.kind?BC_DIRECT_PART:BC_DIRECT_MEDIA));
    }
    CHECK(received==start+1 && pm_binding.state==4 && zeroed(&s->media,sizeof s->media));
    pm_binding.pending=PM_NOTE;s->now+=25;media_pump(s);
    CHECK(s->media.kind);
    ++s->view.link[0].generation;
    media_pump(s);
    CHECK(pm_binding.state==6 && zeroed(&s->media,sizeof s->media));
    sodium_memzero(test_key,sizeof test_key);
    tx_done(s);free(s);
}

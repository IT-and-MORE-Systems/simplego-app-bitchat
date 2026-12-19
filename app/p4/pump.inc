// Single worker. Only the current authenticated direct link may carry this plan.
pm_binding_t pm_binding;
static void finish_media(bc_run_t *s,unsigned result){
    sodium_memzero(&s->media,sizeof s->media);
    if(result==4)++pm_binding.tx;
    if(result>=5)++pm_binding.failures;
    pm_binding.state=result;
}
static void media_pump(bc_run_t *s){
    pm_job_t *j=&s->media;
    pm_binding_t *b=&pm_binding;
    if(atomic_exchange(&b->cancel,0)||s->pressure||bc_quitting()){
        b->pending=0;
        if(j->kind||b->state==1)finish_media(s,6);
        return;
    }
    unsigned intent=atomic_exchange(&b->pending,0);
    if(intent&&!j->kind){j->kind=intent;j->deadline=s->now+15000;b->state=1;}
    if(!j->kind)return;
    if(s->now>=j->deadline||!s->writable||(s->writable&(s->writable-1))||
       !allowed(s,b->peer)){finish_media(s,5);return;}
    unsigned i=0;
    while(!(s->writable&(1u<<i)))++i;
    bc_radio_link_t *l=&s->view.link[i];
    if(!j->link)j->link=l->generation;
    if(j->link!=l->generation){finish_media(s,6);return;}
    bc_session_t *p=session(s,b->peer);
    if(!j->plan.size){
        if(!p||!p->generation){
            if(j->requested)return;
            j->requested=true;
            if(p&&p->started)return;
            uint8_t x[32];
            bool ok=bc_loan_key(s,x,NULL)&&bc_direct_begin(s->db,&s->mesh,b->peer,x,s->now,s->utc,&s->encrypted)
                &&send_frame(s,&s->encrypted,0);
            sodium_memzero(x,sizeof x);
            if(!ok)finish_media(s,5);
            return;
        }
        if(!p->peer_state&&s->now-p->born<5000){b->state=2;return;}
        uint8_t sk[64];
        bool ok=pm_ready(s->db,p)&&bc_loan_key(s,NULL,sk)&&
            pm_prepare(s->db,p,&s->mesh,&j->plan,j->kind,l->budget,s->utc,sk);
        sodium_memzero(sk,sizeof sk);
        if(!ok){finish_media(s,5);return;}
        b->state=3;
    }
    if(s->count||s->pace>s->now)return;
    size_t n;
    pm_plan_t *t=&j->plan;
    if(!pm_next(s->db,p,&s->mesh,t,s->part,sizeof s->part,&n)||n>l->budget||
       b->cancel||bc_quitting()){finish_media(s,6);return;}
    unsigned tag=BC_TAG_PRIVATE|(t->index?0:BC_FIRST)|(t->split.count?BC_SPLIT:0);
    if(t->index+1>=t->split.count)tag|=BC_LAST;
    bc_tx_result_t rc=bc_radio_post(&s->radio,i,l->generation,s->part,n,tag);
    if(rc==BC_TX_BUSY)return;
    if(rc!=BC_TX_OK){finish_media(s,7);return;}
    ++b->parts;++s->stats.packets_out;
    s->pace=s->now+20;
    if(++t->index>=t->split.count)finish_media(s,4);
}

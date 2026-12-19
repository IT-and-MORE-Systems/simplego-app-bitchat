// Single service worker publishes only completed entries. The UI is the sole reader.
static atomic_uint produced,consumed;
static Event *reserve(int op){
    if(!enabled)return NULL;
    unsigned w=produced;
    if(w-consumed>=16){overflow=true;return NULL;}
    Event *e=queue+(w%16);e->op=op;return e;
}
static void publish_event(void){produced++;}
static void incoming(const sgbc_message_t *x){
    if(!x||!x->text||!x->text_len||x->text_len>(x->is_private?SGBC_PRIVATE_MAX:SGBC_PUBLIC_MAX)
       ||memchr(x->text,0,x->text_len))return;
    Event *e=reserve(IN);if(!e)return;
    Message *m=&e->msg;m->priv=x->is_private;m->stamp=x->timestamp_ms;
    memcpy(m->fp,x->peer_fp,32);memcpy(m->text,x->text,x->text_len);
    publish_event();
}
static void status(uint64_t id,sgbc_delivery_t state){
    if(state>SGBC_FAILED)return;
    Event *e=reserve(ACK);if(!e)return;
    e->msg.id=id;e->msg.delivery=state;publish_event();
}
static void state_event(sgbc_state_t s){(void)s;}
static void peer_event(const sgbc_peer_t *p,sgbc_peer_event_t e){(void)p;(void)e;}
bool capability(const uint8_t *fp,const uint8_t *key,uint64_t caps){
    if(!enabled||!host.allow_peer(fp,key)||!phone.commit(fp,key,caps))return false;
    Event *e=reserve(CAPS);if(!e)return false;
    e->msg.type=!!(caps&256);memcpy(e->msg.fp,fp,32);publish_event();return true;
}
bool receive_file(const uint8_t *fp,unsigned type,const uint8_t *data,size_t n){
    if(!enabled||!data||!n||n>FILE_LIMIT||(type!=PHOTO&&type!=VOICE))return false;
    Event *e=reserve(IN);if(!e)return false;
    uint64_t h=phone.store(type,data,n);if(!h)return false;
    Message *m=&e->msg;m->priv=true;m->type=type;m->handle=h;m->stamp=host.utc_ms();
    memcpy(m->fp,fp,32);publish_event();return true;
}
static void remove_event(void){
    erase_bytes(queue+(consumed%16),sizeof(Event));consumed++;
}
static void discard_queue(void){
    while(consumed!=produced){drop(&queue[consumed%16].msg);remove_event();}
    overflow=false;
}
// Called by the UI reaper, never by the service worker.
void file_result(uint64_t h,bool ok){
    for(unsigned j=0;j<app.count;j++){
        Message *m=&app.rows[j];
        if(m->mine&&m->type&&m->handle==h){m->delivery=ok?SGBC_SENT:SGBC_FAILED;app.dirty=true;break;}
    }
}

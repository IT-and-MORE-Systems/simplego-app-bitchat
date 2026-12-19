// No text console after admission. The old diagnostic application rejects the read-only version probe.
static const sgbc_host_t owner={
    .load=load_record,.store=store_record,.wipe_all=clear_record,.on_peer=peer_event,
    .on_message=message_event,.on_delivery=delivery_event,.on_state=state_event,.on_wipe=wipe_event,
    .mem_request=reserve,.mem_release=unreserve,.utc_ms=utc_ms,.entropy_ready=entropy,
    .ble_claim=claim,.ble_release=release,.allow_peer=pinned
};
static bool idle(void){
    sgbc_stats_t s={0};
    return !pending&&!claimed&&!grants[0]&&grants[1]==sizeof(Console)&&
        !faults&&sgbc_stats(&s)==0&&s.state==SGBC_OFF;
}
static void halt(void){
    u->session=false;
    if(pending){pm_binding.cancel=1;sgbc_stop();}
}
static bool launch(Packet *p){
    if(u->started||!idle()||p->stamp<1767225600000ULL||p->stamp>=4102444800000ULL||
       sodium_is_zero(p->fp,32))return false;
    anchor_ms=p->stamp;anchor_us=esp_timer_get_time();
    memcpy(u->pin,p->fp,32);sodium_memzero(&pm_binding,sizeof pm_binding);
    pm_binding.io=(pm_host_t){NULL,authorize_media,commit_media,media_load,media_store};
    sgbc_config_t cfg={.nickname="Lab",.priority=4,.power=SGBC_POWER_BALANCED};
    bc_diag_reset();bm_begin();pending=true;
    if(sgbc_start(&owner,&cfg)!=0){pending=false;bm_invalidate();return false;}
    u->started=true;return true;
}
static bool execute(Packet *p,Packet *r){
    r->op=p->op;
    if(p->op==BEGIN_BLE)return launch(p);
    if(p->op==END_BLE){pm_binding.cancel=1;return !sgbc_stop();}
    if(p->op==POLL){if(pending)next_event(r);return true;}
    if(!u->started||!pending||!p->epoch||p->epoch!=u->epoch)return false;
    if(p->op==POST){
        if(!p->n||p->kind>1||memchr(p->data,0,p->n)||
           (p->kind&&(p->n>SGBC_PRIVATE_MAX||sodium_memcmp(p->fp,u->pin,32))))return false;
        p->data[p->n]=0;
        uint64_t id=0;
        int rc=p->kind?sgbc_send_private(p->fp,(char*)p->data,&id):sgbc_send_public((char*)p->data,&id);
        r->id=id;return !rc;
    }
    if(p->op==FILE_PUT)return upload(p);
    if(p->op==FILE_GET)return download(p,r);
    return false;
}
static bool request(size_t len){
    if(len==6&&!memcmp(u->line,"BCAPP1",6)&&idle()&&!u->started){
        esp_fill_random(u->cookie,16);u->seq=0;u->session=true;u->last=esp_timer_get_time();
        hexout(u->line,u->cookie,16);u->line[32]=0;
        printf("BCAPP1 %s\n",u->line);return true;
    }
    if(!u->session||len<2||u->line[0]!='!')return false;
    Packet *p=&u->request,*r=&u->response;
    uint8_t *b=u->binary;int size=unhex(b,u->line+1,len-1);size_t n=0;
    if(size<28||(b[0]&128)||psa_aead_decrypt(key_id,PSA_ALG_GCM,b,12,NULL,0,b+12,size-12,
       (uint8_t*)p,sizeof *p,&n)!=PSA_SUCCESS||!shape(p,n)||p->seq!=u->seq+1||!p->seq||
       sodium_memcmp(p->cookie,u->cookie,16))return false;
    u->seq=p->seq;u->last=esp_timer_get_time();
    memset(r,0,sizeof *r);
    bool ok=execute(p,r);
    r->magic=MAGIC;r->seq=p->seq;memcpy(r->cookie,u->cookie,16);
    sgbc_stats_t stats={0};sgbc_stats(&stats);r->state=stats.state;
    if(r->op!=PEER&&r->op!=MESSAGE)r->epoch=u->epoch;
    r->connected=r->epoch&&r->epoch==u->epoch;
    if(r->state==SGBC_OFF&&!idle())r->state=SGBC_STOPPING;
    if(!ok)r->status=0xff;
    if(p->op==POLL&&r->op==POLL)r->kind=pm_binding.proved?1:0;
    b[0]|=128;
    if(psa_aead_encrypt(key_id,PSA_ALG_GCM,b,12,NULL,0,(uint8_t*)r,HEADER+r->n,
            b+12,SEALED-12,&n)!=PSA_SUCCESS)return false;
    u->line[0]='!';hexout(u->line+1,b,n+12);u->line[1+2*(n+12)]='\n';
    size_t wire=2+2*(n+12);
    if(fwrite(u->line,1,wire,stdout)!=wire)return false;
    if(r->state==SGBC_OFF&&u->started)u->session=false;
    return true;
}
static void clear_frame(void){
    sodium_memzero(u->line,sizeof u->line);sodium_memzero(u->binary,sizeof u->binary);
    sodium_memzero(&u->request,sizeof u->request);sodium_memzero(&u->response,sizeof u->response);
}
void app_main(void){
    setvbuf(stdout,NULL,_IONBF,0);
    if(usb_serial_jtag_is_driver_installed()||fcntl(STDIN_FILENO,F_SETFL,0)<0||
       psa_crypto_init()!=PSA_SUCCESS||!reserve(sizeof(Console),false))return;
    u=heap_caps_calloc(1,sizeof *u,caps[EXTERNAL]);if(!u)return;
    psa_key_attributes_t a=PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a,PSA_KEY_TYPE_AES);psa_set_key_bits(&a,256);
    psa_set_key_algorithm(&a,PSA_ALG_GCM);psa_set_key_usage_flags(&a,PSA_KEY_USAGE_DECRYPT|PSA_KEY_USAGE_ENCRYPT);
    if(psa_import_key(&a,bridge_key,32,&key_id)!=PSA_SUCCESS)return;
    size_t len=0;uint8_t buf[64];bool bad=false;
    for(;;){
        int64_t now=esp_timer_get_time();
        if(u->session&&(u->overflow||now-u->last>LEASE_US||usb_serial_jtag_is_driver_installed()))halt();
        if(!u->session&&u->started&&idle()){
            sodium_memzero(u,sizeof *u);sodium_memzero(&pm_binding,sizeof pm_binding);len=0;bad=false;
        }
        for(unsigned j=0;j<256;j++){
            ssize_t got=read(STDIN_FILENO,buf,sizeof buf);
            if(usb_fault(got<0?errno:0,esp_timer_get_time())){
                if(usb.streak==1){halt();len=0;clear_frame();}
                break;
            }
            if(got<=0)break;
            for(int i=0;i<got;i++){
                unsigned c=buf[i];
                if(c=='\r')continue;
                if(c=='\n'){
                    if(bad||(len&&!request(len)))halt();
                    len=0;bad=false;clear_frame();
                }else if(len>=sizeof u->line-1){bad=true;halt();}
                else u->line[len++]=(char)c;
            }
            sodium_memzero(buf,sizeof buf);
        }
        vTaskDelay(1);
    }
}

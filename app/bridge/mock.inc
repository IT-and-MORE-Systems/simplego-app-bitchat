// Compiled only into build/adapter-tests.exe. No serial calls.
#include <assert.h>
#include <stdio.h>
static atomic_int script,posted,uploads,ends,starts;
static uint32_t sent;
static uint64_t object;
static uint8_t sample[FILE_CAP];
static bool mock_device(Packet *p,Packet *r){
    static unsigned generation=1;
    *r=(Packet){.state=SGBC_RUNNING,.connected=1,.op=p->op,.epoch=generation};
    if(p->op==POST||p->op==FILE_PUT||p->op==FILE_GET)assert(p->epoch==generation);
    memcpy(r->fp,pinned_fp,32);
    switch(p->op){
    case BEGIN_BLE:starts++;assert(matches(p->fp));return true;
    case END_BLE:ends++;r->state=SGBC_OFF;return true;
    case POST:
        posted++;r->id=900+posted;
        if(posted==1){assert(!p->kind);script=3;}
        else if(posted==2){assert(p->kind&&matches(p->fp));script=5;}
        else return false;
        return true;
    case FILE_PUT:
        assert(chunk(p,sent,FILE_CAP)&&!memcmp(p->data,sample+sent,p->n));sent+=p->n;
        if(sent==FILE_CAP){sent=0;object=p->id;uploads++;script=10;}
        return true;
    case FILE_GET:
        r->kind=p->kind;r->total=p->total;r->offset=p->offset;r->n=BLOCK;
        memcpy(r->data,sample+p->offset,r->n);return true;
    case POLL:break;
    default:return false;
    }
    int step=atomic_exchange(&script,0);
    switch(step){
    case 1:case 5:
        r->op=PEER;r->status=step==1?0:3;r->n=1;r->data[0]='A';if(step==5)script=6;break;
    case 2:r->op=MESSAGE;r->kind=1;r->n=1;r->data[0]='B';script=15;break;
    case 15:r->op=MESSAGE;r->n=1;r->data[0]='C';break;
    case 3:case 6:case 7:
        r->op=DELIVERY;r->id=step==3?901:902;r->kind=step==3?SGBC_SENT:step==6?SGBC_DELIVERED:SGBC_READ;
        if(step==6)script=7;
        if(step==7)script=8;
        break;
    case 8:r->op=MESSAGE;r->kind=1;r->n=1;r->data[0]='D';break;
    case 10:r->op=SUBMITTED;r->kind=1;r->id=object;break;
    case 11:case 12:r->op=MEDIA;r->kind=step-10;r->total=FILE_CAP;break;
    case 13:r->connected=0;r->epoch=0;generation++;break;
    default:r->kind=1;
    }
    return true;
}
static uint32_t expected;
static char response[HEX_CAP];
static bool open_usb(void){
    uint8_t key[32]={7};expected=0;return init_crypto(key);
}
static bool write_usb(const char *s,size_t n){
    if(n==7&&!memcmp(s,"BCAPP1\n",7)){
        strcpy(response,"BCAPP1 0102030405060708090a0b0c0d0e0f10");return true;
    }
    assert(s[0]=='!'&&s[n-1]=='\n');
    uint8_t b[SEALED];int len=unhex(b,s+1,n-2);Packet req={0},res;
    assert(len>=28&&!(b[0]&128)&&crypt_packet(&req,b,len-28,false)&&shape(&req,len-28));
    assert(req.seq==++expected&&!memcmp(req.cookie,cookie,16));
    if(!mock_device(&req,&res))return false;
    res.magic=MAGIC;res.seq=req.seq;memcpy(res.cookie,req.cookie,16);
    b[0]|=128;len=HEADER+res.n;
    assert(crypt_packet(&res,b,len,true));
    response[0]='!';hexout(response+1,b,len+28);response[1+2*(len+28)]=0;
    return true;
}
static int read_usb(char *line){strcpy(line,response);return strlen(line);}
#define WAIT_FOR(x) do{unsigned attempts=500;while(!(x)&&attempts--){Sleep(5);tick_app();}assert(x);render();}while(0)
static void run_checks(void){
    script=1;assert(start_app());WAIT_FOR(app.people[0].online);
    open_chat(-1);assert(send_text("a"));WAIT_FOR(app.rows[0].delivery==SGBC_SENT);
    script=2;WAIT_FOR(app.count==2);assert(!app.rows[1].priv);
    open_chat(0);assert(!media_ready());uint64_t id;uint8_t other[32]={3};
    assert(sgbc_send_private(other,"a",&id)!=0);
    assert(send_text("b"));WAIT_FOR(app.count==4&&media_ready());
    assert(app.rows[2].delivery==SGBC_READ&&app.rows[3].priv);
    for(int k=1;k<=2;k++){
        size_t n;sample[0]=255;sample[1]=216;sample[FILE_CAP-2]=255;sample[FILE_CAP-1]=217;
        memcpy(sample+4,"ftyp",4);
        unsigned pos=app.count;assert(send_attachment(store(k,sample,sizeof sample),k));
        WAIT_FOR(app.rows[pos].delivery==SGBC_SENT);
        script=10+k;WAIT_FOR(app.count==pos+2);
        const uint8_t *b=borrow(app.rows[pos+1].handle,k,&n);
        assert(b&&n==FILE_CAP&&!memcmp(b,sample,n));
    }
    script=13;WAIT_FOR(!app.people[0].online);assert(!media_ready()&&!send_text("x"));
    script=1;WAIT_FOR(app.people[0].online);assert(!media_ready());
    stop_app(false);WAIT_FOR(app.state==SGBC_OFF);assert(ends==1&&reason==4&&!app.count&&uploads==2);
    for(unsigned i=0;i<52;i++)assert(!pool[i].id);
    script=1;assert(start_app());WAIT_FOR(app.people[0].online);open_chat(-1);
    assert(send_text("x"));WAIT_FOR(app.state==SGBC_OFF);live_close();
    assert(starts==2&&posted==3&&reason==3&&!app.count);
}



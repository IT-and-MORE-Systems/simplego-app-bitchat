#include "binding.h"
#include "assets.h"
static atomic_uint armed;
static bool lab_allow(void *ctx,const uint8_t *fp,const uint8_t *signing){
    (void)ctx;(void)signing;
    return atomic_load(&armed)==1 && !sodium_memcmp(fp,pm_binding.peer,32);
}
static bool lab_commit(void *ctx,const uint8_t *fp,const uint8_t *ed,uint64_t caps){
    (void)ctx;(void)fp;(void)ed;
    pm_binding.proved=(caps&PM_BIT)!=0;
    return true;
}
static bool lab_load(void *ctx,unsigned type,media_file_t *out){
    (void)ctx;
    bool jpg=type==PM_JPEG;
    *out=(media_file_t){.name={(const uint8_t *)(jpg?"test.jpg":"test.m4a"),8},
       .mime={(const uint8_t *)(jpg?"image/jpeg":"audio/mp4"),jpg?10:9},
       .content={jpg?photo:note,jpg?sizeof photo:sizeof note}};
    return true;
}
static bool lab_store(void *ctx,unsigned kind,const uint8_t *data,size_t len){
    (void)ctx;
    if(!data||!len||len>PM_LIMIT||armed!=1)return false;
    pm_binding.last_kind=kind;pm_binding.last_size=len;++pm_binding.rx;
    return true; /* observe and discard, no persistent recordings */
}
static void lab_reset(void){
    armed=0;
    sodium_memzero(&pm_binding,sizeof pm_binding);
    pm_binding.io=(pm_host_t){.authorized=lab_allow,.commit=lab_commit,.load=lab_load,.store=lab_store};
}
static int lab_cmd(const char *arg){
    pm_binding_t *b=&pm_binding;
    if(!strcmp(arg,"status")){
        printf("MEDIA v=1 state=%u proof=%u tx=%u parts=%u rx=%u kind=%u bytes=%u failures=%u\n",
            b->state,b->proved,b->tx,b->parts,b->rx,b->last_kind,b->last_size,b->failures);
        return SGBC_OK;
    }
    if(!strcmp(arg,"cancel")){armed=2;b->cancel=1;return SGBC_OK;}
    if(!selected_valid)return SGBC_UNKNOWN_PEER;
    if(!strcmp(arg,"arm")&&!armed){
        memcpy(b->peer,selected,32);armed=1;return SGBC_OK;
    }
    unsigned kind=!strcmp(arg,"jpeg")?PM_JPEG:!strcmp(arg,"note")?PM_NOTE:0;
    if(!kind||!lab_allow(NULL,selected,NULL))return SGBC_INVALID;
    if(b->pending||(b->state>=1&&b->state<=3))return SGBC_BUSY;
    b->state=1;b->pending=kind;return SGBC_OK;
}

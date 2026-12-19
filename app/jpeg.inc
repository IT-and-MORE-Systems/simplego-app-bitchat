// LVGL's bundled TJpgDec produces BGR888. Decode only on explicit open.
#include "src/libs/tjpgd/tjpgd.h"
#if JD_FORMAT != 0
#error Expected LVGL BGR888
#endif
typedef struct {const uint8_t *p;size_t left;unsigned scale,w,h;uint16_t *pixels;} Reader;
static size_t read_jpg(JDEC *jd,uint8_t *dst,size_t n){
    Reader *r=jd->device;
    if(n>r->left)n=r->left;
    if(dst)memcpy(dst,r->p,n);
    r->p+=n;r->left-=n;return n;
}
static int write_jpg(JDEC *jd,void *block,JRECT *area){
    Reader *r=jd->device;uint8_t *s=block;
    if(area->right>=jd->width||area->bottom>=jd->height)return 0;
    for(unsigned y=area->top;y<=area->bottom;y++)for(unsigned x=area->left;x<=area->right;x++,s+=3)
        if(!(x%r->scale||y%r->scale))r->pixels[y/r->scale*r->w+x/r->scale]=(s[2]>>3<<11)|(s[1]>>2<<5)|(s[0]>>3);
    return 1;
}
static void forget_image(void){
    if(image.data){
        lv_image_cache_drop(&image);
        erase_bytes((void*)image.data,image.data_size);lv_free((void*)image.data);
    }
    erase_bytes(&image,sizeof image);
}
static bool decode(const uint8_t *p,size_t n){
    Reader r={.p=p,.left=n};JDEC d={0};
    void *work=lv_malloc(4096);
    if(!work)return false;
    bool ok=jd_prepare(&d,read_jpg,work,4096,&r)==JDR_OK&&d.width&&d.height&&d.width<=2048&&d.height<=2048;
    if(ok){
        r.scale=((d.width>d.height?d.width:d.height)+319)/320;
        r.w=(d.width+r.scale-1)/r.scale;r.h=(d.height+r.scale-1)/r.scale;
        image.data_size=r.w*r.h*2;r.pixels=lv_malloc_zeroed(image.data_size);
        image.data=(const uint8_t*)r.pixels;
        image.header.magic=LV_IMAGE_HEADER_MAGIC;image.header.cf=LV_COLOR_FORMAT_RGB565;
        image.header.w=r.w;image.header.h=r.h;image.header.stride=r.w*2;
        ok=r.pixels&&jd_decomp(&d,write_jpg,0)==JDR_OK;
    }
    erase_bytes(&d,sizeof d);erase_bytes(work,4096);lv_free(work);
    if(!ok)forget_image();
    return ok;
}

// SPDX-License-Identifier: AGPL-3.0-only
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include "app.h"
#include "lvgl.h"
#include "ui_nav.h"
#include <stdio.h>
#include <assert.h>
void preview_init(void);
void preview_toggle(void);
void simulate(unsigned);
static HWND window;
static uint32_t pixels[800][480],draw[480*64];
static BITMAPINFO bmi={.bmiHeader={.biSize=sizeof(BITMAPINFOHEADER),.biWidth=480,.biHeight=-800,
    .biPlanes=1,.biBitCount=32,.biCompression=BI_RGB}};
static int mx,my;static bool down,testing;
static lv_indev_t *mouse;
static lv_display_t *screen;
static RECT bounds;
static ui_page_t page;
bool ui_nav_busy(void){return false;}
ui_page_t *ui_nav_top(void){return &page;}
ui_page_t *ui_nav_push(const ui_page_def_t *def,intptr_t arg,ui_tr_t tr){
    if(page.def||tr!=UI_TR_PUSH)return NULL;
    page.def=def;page.arg=arg;page.root=lv_screen_active();def->build(&page);return &page;
}
#ifndef LIVE
void play_tone(bool on){
    if(testing)return;
    if(!on)PlaySoundW(NULL,NULL,0);
    else PlaySoundW(MAKEINTRESOURCEW(101),GetModuleHandle(NULL),SND_RESOURCE|SND_ASYNC|SND_NODEFAULT);
}
#endif
static void flush(lv_display_t *d,const lv_area_t *a,uint8_t *buf){
    size_t w=a->x2-a->x1+1;
    for(int y=a->y1;y<=a->y2;y++){memcpy(&pixels[y][a->x1],buf,w*4);buf+=w*4;}
    lv_display_flush_ready(d);
}
static void read_mouse(lv_indev_t *dev,lv_indev_data_t *v){
    (void)dev;v->point.x=mx;v->point.y=my;v->state=down?LV_INDEV_STATE_PRESSED:LV_INDEV_STATE_RELEASED;
}
static void frame(unsigned ms){
    lv_tick_inc(ms);
#ifndef LIVE
    simulate(ms);
#endif
    lv_timer_handler();
    if(app.dirty)render();
}
#ifndef LIVE
static void click(int x,int y){
    mx=x;my=y;down=true;lv_indev_read(mouse);frame(40);down=false;lv_indev_read(mouse);frame(40);frame(120);
}
static void save_screen(const char *file){
    lv_refr_now(screen);
    BITMAPFILEHEADER hdr={.bfType=0x4d42,.bfOffBits=54,.bfSize=54+sizeof pixels};
    FILE *f=fopen(file,"wb");assert(f);
    fwrite(&hdr,1,14,f);fwrite(&bmi.bmiHeader,1,40,f);fwrite(pixels,1,sizeof pixels,f);fclose(f);
}
static int tests(void){
    testing=true;
    for(int i=0;i<8;i++)frame(110);
    assert(app.state==SGBC_RUNNING&&app.count==3);save_screen("build/nearby.bmp");
    click(135,184);assert(app.page==CHAT&&app.target==-1);
    ui_char('H');ui_char('i');ui_char(13);frame(100);assert(app.count==4);
    for(int i=0;i<10;i++)frame(210);
    assert(app.rows[3].delivery==SGBC_SENT&&app.count==5&&!media_ready());
    click(37,71);click(160,352);assert(app.target==0&&media_ready());
    ui_char('O');ui_char('K');click(408,742);
    for(int i=0;i<10;i++)frame(210);
    assert(app.rows[5].delivery==SGBC_READ&&app.count==7);
    click(36,738);assert(app.page==ATTACH);click(175,382);
    for(int i=0;i<10;i++)frame(210);
    assert(app.count==9&&app.rows[8].type==PHOTO);
    click(36,738);click(202,457);
    for(int i=0;i<10;i++)frame(210);
    assert(app.count==11&&app.rows[10].type==VOICE);
    save_screen("build/chat.bmp");
    app.viewing=app.rows[8].handle;app.page=VIEW;render();frame(100);save_screen("build/photo.bmp");
    assert(pixels[350][225]!=pixels[300][105]);
    click(238,695);preview_toggle();frame(220);assert(!media_ready()&&!send_text("offline"));
    preview_toggle();frame(210);assert(!media_ready());
    char x[257];memset(x,'x',256);x[256]=0;assert(!send_text(x));x[255]=0;assert(send_text(x));
    for(int i=0;i<10;i++)frame(210);
    assert(media_ready());open_chat(1);assert(!media_ready());
    assert(send_text("hello"));for(int i=0;i<10;i++)frame(210);
    assert(app.rows[app.count-1].delivery==0&&!app.rows[app.count-1].mine);
    assert(app.rows[app.count-2].delivery==SGBC_READ);
    click(410,71);frame(120);assert(app.locked&&app.state==SGBC_OFF&&!app.count);
    for(unsigned i=0;i<sizeof app.rows;i++)assert(!((unsigned char*)app.rows)[i]);
    click(220,666);assert(!app.locked);click(200,681);
    for(int i=0;i<8;i++)frame(110);
    assert(app.state==SGBC_RUNNING);click(244,748);frame(120);assert(app.state==SGBC_OFF);
    FILE *f=fopen("build/pass.txt","w");fprintf(f,"PASS LVGL interactions, lifecycle, media and authentication. App %u bytes\n",(unsigned)sizeof app);fclose(f);
    return 0;
}
#endif
static LRESULT CALLBACK proc(HWND h,UINT msg,WPARAM key,LPARAM pos){
    switch(msg){
    case WM_TIMER:frame(16);InvalidateRect(h,NULL,FALSE);return 0;
    case WM_PAINT:{
        PAINTSTRUCT p;HDC dc=BeginPaint(h,&p);GetClientRect(h,&bounds);
        SetStretchBltMode(dc,HALFTONE);
        StretchDIBits(dc,0,0,bounds.right,bounds.bottom,0,0,480,800,pixels,&bmi,DIB_RGB_COLORS,SRCCOPY);EndPaint(h,&p);return 0;}
    case WM_LBUTTONDOWN:case WM_LBUTTONUP:case WM_MOUSEMOVE:
        mx=MulDiv((short)LOWORD(pos),480,bounds.right);my=MulDiv((short)HIWORD(pos),800,bounds.bottom);
        if(msg==WM_LBUTTONDOWN){down=true;SetCapture(h);}
        if(msg==WM_LBUTTONUP){down=false;ReleaseCapture();}
        lv_indev_read(mouse);return 0;
    case WM_CHAR:ui_char((unsigned)key);return 0;
    case WM_KEYDOWN:
#ifndef LIVE
        if(key==VK_F6)preview_toggle();
#endif
        if(key==VK_ESCAPE&&!app.locked)page.def->back(&page);
        if(key==VK_F8)bitchat_lock();
        return 0;
#ifdef LIVE
    case WM_CLOSE:
        KillTimer(h,1);live_close();
        if(!strcmp(live_status(),"OFF unbestätigt"))MessageBoxW(h,L"USB getrennt. Bluetooth OFF unbestätigt.",L"SimpleGo",MB_ICONWARNING);
        DestroyWindow(h);return 0;
#endif
    case WM_DESTROY:page.def->destroy(&page);tick_app();PostQuitMessage(0);return 0;
    }
    return DefWindowProcW(h,msg,key,pos);
}
int WINAPI WinMain(HINSTANCE inst,HINSTANCE prev,LPSTR args,int show){
    (void)prev;testing=strstr(args,"--test")!=NULL;
    if(testing){freopen("build/errors.log","w",stderr);_set_error_mode(_OUT_TO_STDERR);}
    lv_init();screen=lv_display_create(480,800);
    lv_display_set_color_format(screen,LV_COLOR_FORMAT_XRGB8888);
    lv_display_set_buffers(screen,draw,NULL,sizeof draw,LV_DISPLAY_RENDER_MODE_PARTIAL);
    lv_display_set_flush_cb(screen,flush);
    mouse=lv_indev_create();lv_indev_set_type(mouse,LV_INDEV_TYPE_POINTER);lv_indev_set_read_cb(mouse,read_mouse);
#ifdef LIVE
    if(!live_init())return 2;
    render();if(testing)return live_test();
    const wchar_t *caption=L"SimpleGo  /  Bitchat    ·    COM6";
#else
    preview_init();start_app();render();if(testing)return tests();
    const wchar_t *caption=L"SimpleGo  /  Bitchat    ·    Offline-Vorschau";
#endif
    SetProcessDPIAware();
    WNDCLASSW cls={.hInstance=inst,.lpszClassName=L"SimpleGoBitchat",.lpfnWndProc=proc,.hCursor=LoadCursor(NULL,IDC_ARROW)};
    RegisterClassW(&cls);RECT area;SystemParametersInfoW(SPI_GETWORKAREA,0,&area,0);
    int height=area.bottom-area.top-70;if(height>800)height=800;
    RECT rect={0,0,height*3/5,height};DWORD style=WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX;
    AdjustWindowRect(&rect,style,FALSE);
    window=CreateWindowW(cls.lpszClassName,caption,style,CW_USEDEFAULT,CW_USEDEFAULT,
      rect.right-rect.left,rect.bottom-rect.top,NULL,NULL,inst,NULL);
    ShowWindow(window,show);SetTimer(window,1,16,NULL);MSG m;
    while(GetMessageW(&m,NULL,0,0)>0){TranslateMessage(&m);DispatchMessageW(&m);}
    return 0;
}


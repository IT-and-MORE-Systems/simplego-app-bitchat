"""Offline application-only link. No loader, serial discovery or writes to the original build."""
from pathlib import Path
import tempfile,sys,subprocess as sp,os,json,hashlib,shutil
D=Path(__file__).resolve().parent
M=D.parents[1]/'gatt_s3/nx/media'
G=M/'overlay_src'
B=M/'out/esp32s3-4/build'
sys.path[:0]=[str(M),str(M.parent/'identity_lab'),str(M.parents[1]),str(M.parents[2]/'tx_s3')]
import compile_targets as c
from protect import protect
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
original=B/'bitchat_demo.bin'
assert __debug__ and sha(original)=='75b032b65c3bcfec8bcf09648ac1483282f34e9b21839cfb2edeb947b6f530a9'
for line in (M/"sources.sha256").read_text().splitlines():
    pin,name=line.split("  ")
    assert sha(M/name)==pin
def call(cmd,cwd=D):
    sp.run(cmd,cwd=cwd,check=True,env=dict(os.environ,TMP=str(D),TEMP=str(D),TMPDIR=str(D)))
def rep(s,a,b):
    assert s.count(a)==1,a
    return s.replace(a,b)
main=(G/'main.c').read_text()
main=main[:main.index('static void peer_event')]+ '#include "device.inc"\n'+main[main.index('static struct {\n    unsigned errors'):main.index('#ifdef ESP_PLATFORM\n/* Pure counting')]+ '#include "console.inc"\n'
main=main[:main.index('static atomic_uint peer_events')]+'static atomic_uint expected;\n'+main[main.index('static int64_t anchor_us'):]
main=main[:main.index('/* T-Deck')]+main[main.index('#include "sdkconfig.h"'):]
(D/'main.c').write_text(main)
(D/'bc_worker.c').write_text(rep((G/'bc_worker.c').read_text(),'    media_pump(s);','    extern void bridge_pump(bool);\n    bridge_pump(false);media_pump(s);bridge_pump(true);'))
(D/'pump.inc').write_text(rep((G/'pump.inc').read_text(),'if(j->kind)finish_media(s,6);','if(j->kind||b->state==1)finish_media(s,6);'))
worker=D/'bc_worker.c'
worker.write_text(rep(rep(worker.read_text(),'        receive(s);','        receive(s);\n        presence(s);'),'if (previous && !retained) {','''if (previous && !retained) {
        for(unsigned j=0;j<BC_PEERS;j++)bc_publish_peer(s,j,NULL);'''))
worker.write_text(rep(worker.read_text(),'    s->view = v;','''    extern void bridge_link(uint32_t);
    uint32_t route=0;
    for(unsigned j=0;j<BC_RADIO_LINKS;j++)
        if(s->writable&(1u<<j))route=v.link[j].generation;
    bridge_link(route);
    s->view = v;'''))
db=json.loads((B/'compile_commands.json').read_bytes())
vault=D/'pair.dpapi'
if not vault.exists():
    with vault.open('xb') as f:f.write(protect(os.urandom(32)))
key=protect(vault.read_bytes(),True)
assert len(key)==32
with tempfile.TemporaryDirectory(dir=D) as tmp:
    t=Path(tmp)
    (t/'bridge_key.h').write_text('static const unsigned char bridge_key[32]={'+','.join(map(str,key))+'};\n')
    for name,lib in [('main.c','main'),('bc_worker.c','simplego_bitchat')]:
        row,=[r for r in db if Path(r['file']).name==name and ('overlay_src' in r['file'] or 'generated' in r['file'])]
        opts=c.args(row['command'])
        cc=Path(opts[0])
        assert cc.samefile(c.JOBS[0][3]) and '-DIDF_VER="v6.1.1"' in opts
        flags=['-I'+str(t),'-I'+str(D),'-I'+str(G)]+[v for v in opts if v.startswith(('-D','-I','-std=','-O'))]
        obj=D/(name+'.obj')
        call([cc,*flags,'@'+str(B/'toolchain/cflags'),'-fstack-usage','-Wall','-Wextra','-Werror','-c',D/name,'-o',obj])
        ar=cc.with_name('xtensa-esp-elf-ar.exe')
        archive='lib'+lib+'.a'
        shutil.copyfile(B/'esp-idf'/lib/archive,D/archive)
        assert sp.check_output([ar,'t',D/archive],text=True).splitlines().count(obj.name)==1
        call([ar,'rcs',D/archive,obj])
desc=(B/'build.ninja').read_text().split('build bitchat_demo.elf: ',1)[1].split('\n\n',1)[0].splitlines()
args=dict(x.strip().split(' = ',1) for x in desc[1:] if ' = ' in x)
obj=desc[0].split(' | ')[0].split()[1]
link=c.args('link '+args['FLAGS']+' '+args['LINK_FLAGS'])[1:]
idx,=[i for i,x in enumerate(link) if '--Map=' in x]
link[idx]='-Wl,--Map='+str(D/'bridge.map')
libs=args['LINK_LIBRARIES']
for lib in ['main','simplego_bitchat']:
    a='lib'+lib+'.a'
    libs=libs.replace('esp-idf/'+lib+'/'+a,'"'+(D/a).as_posix()+'"')
(D/'link.rsp').write_text(obj+' '+args['LINK_PATH']+' '+libs)
elf=D/'bridge.elf'
call([cc.with_name('xtensa-esp32s3-elf-g++.exe'),*link,'@'+str(D/'link.rsp'),'-o',elf],B)
binfile=D/'bridge.bin'
call([sys.executable,'-IB','-m','esptool','--chip','esp32s3','elf2image',*'--flash-mode dio --flash-freq 80m --flash-size 16MB --elf-sha256-offset 0xb0 --flash-mmu-page-size 64KB --min-rev-full 0 --max-rev-full 99'.split(),'-o',binfile,elf])
image=binfile.read_bytes()
assert image[176:208].hex()==sha(elf) and hashlib.sha256(image[:-32]).digest()==image[-32:]
assert len(image)<1536000 and image.count(key)==1
assert sha(original)=='75b032b65c3bcfec8bcf09648ac1483282f34e9b21839cfb2edeb947b6f530a9'
r=dict(bytes=len(image),sha256=sha(binfile),original=sha(original),elf=sha(elf),installed=False)
(D/'candidate.json').write_text(json.dumps(r,indent=2))
print('Offline candidate verified',len(image))


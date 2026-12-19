"""Build the Phone module against the local, pinned P4 component and actual navigation headers."""
import sys,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from build import *
import json,hashlib
media=root.parent/'gatt_s3/nx/media'
sys.path.insert(0,str(media.parent/'identity_lab'))
import compile_targets as c
B,app,pin,cc=c.JOBS[1]
P=media/'p4'
G=media/'overlay_src'
D=root/'p4'
D.mkdir(exist_ok=True)
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
assert __debug__ and (B/'compile_commands.json').is_file()
def run(cmd):
    sp.run(cmd,cwd=D,check=True,env=dict(os.environ,TMP=str(D),TEMP=str(D),TMPDIR=str(D)))
def patch(src,old,new):
    assert src.count(old)==1,old
    return src.replace(old,new)
worker=patch((P/'bc_worker.c').read_text(),'    media_pump(s);','''    extern void media_dispatch(bool);
    media_dispatch(false);
    media_pump(s);
    media_dispatch(true);''')
(D/'bc_worker.c').write_text(worker)
(D/'pump.inc').write_text(patch((G/'pump.inc').read_text(),'if(j->kind)finish_media(s,6);','if(j->kind||b->state==1)finish_media(s,6);'))
# The verified receiver validated the packet, peer and session before its anonymous sink.
# Pass the verified full fingerprint into the app instead of guessing the active chat.
pm=patch((G/'pm.c').read_text(),'db->media->store(db->media->ctx,k,f.content.data,f.content.len)','receive_file(p->fingerprint,k,f.content.data,f.content.len)')
(D/'pm.c').write_text('#include "app.h"\n'+pm)
jobs=json.loads((B/'compile_commands.json').read_bytes())
row,=[r for r in jobs if Path(r['file']).name=='bc_worker.c']
opts=c.args(row['command'])
assert Path(opts[0]).samefile(cc) and '-DIDF_VER="v6.1.1"' in opts
inc=[D,root,P,G,Path(os.environ['IDF_PATH'])/'components/nvs_flash/include',bc/'include',bc/'private',bc/'service',lv,lv/'include',ui,ui.parents[2]/'components/simplego_core/include']
opts=['-I'+str(p) for p in inc]+[x for x in opts if x.startswith(('-D','-I','-std=','-O'))]
opts+=['@'+str(B/'toolchain/cflags'),'-DLV_CONF_INCLUDE_SIMPLE','-DLV_LVGL_H_INCLUDE_SIMPLE','-fstack-usage','-Wall','-Wextra','-Werror','-Wno-deprecated-declarations','-Wno-error=cpp','-ffunction-sections','-fdata-sections']
objects=[]
common=[G/'bc_direct.c' if p.name=='bc_direct.c' else p for p in sorted((bc/'src').glob('*.c'))]
common.extend([bc/'service/bc_runtime.c',bc/'service/bc_identity.c',G/'media_codec.c',
               media.parent/'identity_lab/sealed_identity.c',media.parent/'identity_lab/sealed_nvs.c'])
for path in [root/x for x in ['app.c','page.c','phone_adapter.c','media_port.c']]+[D/'bc_worker.c',D/'pm.c',bc/'port/bc_nimble.c']+common:
    dest=D/(path.name+'.obj')
    run([cc,*opts,'-c',path,'-o',dest])
    objects.append(dest)
target=D/'simplego_bitchat.o'
run([cc.with_name('riscv32-esp-elf-ld.exe'),'-m','elf32lriscv','-r',*objects,'-o',target])
local='app phone bind_phone tick_app start_app stop_app media_dispatch ui_tick ui_char ui_clear ui_mount render home open_chat send_text send_attachment picked picker_ticket request_pick notice name_of media_ready receive_file capability file_result file_binding file_submit file_cancel file_reap erase_bytes'.split()
run([cc.with_name('riscv32-esp-elf-objcopy.exe'),*['--localize-symbol='+s for s in local],target])
ar=cc.with_name('riscv32-esp-elf-ar.exe')
run([ar,'rcs','libsimplego_bitchat_app.a',target])
nm=cc.with_name('riscv32-esp-elf-nm.exe')
symbols=sp.check_output([nm,target],text=True).splitlines()
names={x.split()[-1] for x in symbols if x.strip() and ' U ' not in x}
required='bitchat_open bitchat_lock bitchat_unlock bitchat_quiescent bitchat_picker_ticket bitchat_picked ui_tick render receive_file pm_accept pm_prepare bc_direct_receive sgbc_start sgbc_stop sgbc_send_private sgbc_send_public'.split()
assert set(required)<=names,set(required)-names
imports=[x.split()[-1] for x in symbols if ' U ' in x]
assert not any(x.startswith(('bc_','sgbc_','sg_transport','simplex_','bcp4_')) for x in imports)
assert not set(local)&{x.split()[-1] for x in symbols if x.strip() and x.split()[-2].isupper()}
for p in (root/'phone_app.h',bc/'include/simplego_bitchat.h'):
    (D/p.name).write_bytes(p.read_bytes())
(D/'imports.txt').write_text('\n'.join(imports))
from elftools.elf.elffile import ELFFile
with target.open('rb') as f:
    e=ELFFile(f)
    assert e['e_machine']=='EM_RISCV' and e['e_type']=='ET_REL'
    ram=e.get_section_by_name('.ext_ram.bss')['sh_size']
report=dict(machine='RV32',idf='6.1.1',hosted='3.1.0',archive_bytes=(D/'libsimplego_bitchat_app.a').stat().st_size,
            external_bss=ram,sha256=sha(D/'libsimplego_bitchat_app.a'),verified=required,phone_link=False)
(D/'audit.json').write_text(json.dumps(report,indent=2))
print(report)



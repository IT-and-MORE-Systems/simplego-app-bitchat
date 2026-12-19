from pathlib import Path
import subprocess as sp,sys,os
root=Path(__file__).resolve().parent
os.chdir(root)
lv=Path(os.environ['LVGL_DIR'])
ui=Path(os.environ['SIMPLEGO_UI'])
bc=root.parent/'gatt_s3/nx/inputs/components/simplego_bitchat'
out=root/'build'
out.mkdir(exist_ok=True)
flags=['-std=gnu11','-O1','-DLV_CONF_INCLUDE_SIMPLE','-DLV_LVGL_H_INCLUDE_SIMPLE','-I.',f'-I{lv}',f'-I{lv}/include',f'-I{ui}',f'-I{bc}/include','-ffunction-sections','-fdata-sections']
def compile_ui():
    import concurrent.futures
    files=[p for p in (lv/'src').rglob('*.c') if not any(x in p.parts for x in ['drivers','libs','others']) or set(p.parts)&{'tjpgd','bin_decoder','rle','snapshot','observer','sysmon','ime','fragment','gridnav','file_explorer','font_manager','monkey','translation','test','xml','vg_lite_driver'}]
    files=[p for p in files if 'vg_lite_driver' not in p.parts and ('draw' not in p.parts or p.parent.name=='draw' or 'sw' in p.parts or 'convert' in p.parts)]
    files+=[ui/'fonts'/('ui_font_'+name+'.c') for name in 'inter_400_12 inter_400_14 inter_400_16 inter_600_16 sg_600_24 sg_600_30'.split()]
    def obj(p):
        dest=out/(p.stem+'.o')
        if not dest.exists() or dest.stat().st_mtime<max(p.stat().st_mtime,Path('lv_conf.h').stat().st_mtime):
            sp.run(['gcc',*flags,'-c',p,'-o',dest],check=True)
        return dest
    assert len({p.stem for p in files})==len(files)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        objs=list(pool.map(obj,files))
    (out/'objects.rsp').write_text(' '.join('build/'+p.name for p in objs))
    sp.run(['ar','rcs','build/ui.a','@build/objects.rsp'],check=True)
if __name__=='__main__':compile_ui()


from build import *
import hashlib
media=root.parent/'gatt_s3/nx/media'
compile_ui()
if not (out/'tone.wav').exists():sp.run(['ffmpeg','-loglevel','error','-i',media/'lab.m4a','-ar','22050','-ac','1',out/'tone.wav'],check=True)
(out/'tone.rc').write_text('101 WAVE "build/tone.wav"\n')
sp.run(['windres','build/tone.rc','-O','coff','-o','build/tone.o'],check=True)
exe=root/'SimpleGo-Bitchat.exe'
nav=['-I'+str(ui.parents[2]/'components/simplego_core/include'),'-I'+str(Path(os.environ['IDF_PATH'])/'components/esp_common/include'),'-I'+str(Path(os.environ['P4_BUILD'])/'config')]
sp.run(['gcc',*flags,*nav,'-DPREVIEW',f'-I{media}/overlay_src','-Wno-deprecated-declarations','-Wall','-Werror=implicit-function-declaration','app.c','page.c','phone_adapter.c','desktop.c','preview.c','build/tone.o','build/ui.a','-static','-mwindows','-lgdi32','-lwinmm','-o',exe],check=True)
sp.run([exe,'--test'],check=True,timeout=30)
print((out/'pass.txt').read_text(),exe.stat().st_size,hashlib.sha256(exe.read_bytes()).hexdigest())

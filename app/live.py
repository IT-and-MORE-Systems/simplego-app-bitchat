"""Build the real desktop provider and run only hardware-free checks."""
from build import *
import shutil,json,hashlib
compile_ui()
device=(root/'bridge/device.inc').read_text()
(out/'device_under_test.inc').write_text(device[device.index('enum { EMPTY'):])
sp.run(['gcc',*flags,'-Ibuild','-Ibridge','bridge/device_test.c','-o',out/'device-tests.exe'],check=True)
sp.run([out/'device-tests.exe'],check=True,timeout=10)
codec=Path(shutil.which('ffmpeg')).resolve()
(out/'codec.h').write_text('#define CODEC L'+json.dumps(str(codec))+'\n')
nav=['-I'+str(ui.parents[2]/'components/simplego_core/include'),'-I'+str(Path(os.environ['IDF_PATH'])/'components/esp_common/include'),'-I'+str(Path(os.environ['P4_BUILD'])/'config')]
for mock in ((True,) if "--mock" in sys.argv else (False,True)):
    exe=out/'adapter-tests.exe' if mock else root/'SimpleGo-Bitchat-COM6.exe'
    sp.run(['gcc',*flags,*nav,'-DPREVIEW','-DLIVE','-Ibuild',*(['-DBRIDGE_TEST'] if mock else []),
        '-Wno-deprecated-declarations','-Wall','-Werror=implicit-function-declaration','app.c','page.c','phone_adapter.c',
        'desktop.c','bridge/live.c','build/ui.a','-static','-mwindows','-lgdi32','-lwinmm','-lbcrypt','-lcrypt32','-lcomdlg32','-o',exe],check=True)
    sp.run([exe,'--test'],check=True,timeout=25)
    print('PASS',exe.name,exe.stat().st_size,hashlib.sha256(exe.read_bytes()).hexdigest())


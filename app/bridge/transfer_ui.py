from phone_run import *
from PIL import Image,ImageChops,ImageStat,ImageOps
from io import BytesIO
from pathlib import Path
import hashlib
fixture=Path(ui.__file__).parent/'lab.jpg'
target='/sdcard/Pictures/SGBridge_079913dc.jpg'
assert hashlib.sha256(fixture.read_bytes()).hexdigest()=='079913dc3bd8c4f08f2c4d508803f7e97c9ee870aa6e4a9acfad8194d39cf3e6'
def screen():return Image.open(BytesIO(adb('exec-out','screencap','-p'))).convert('RGB')
def score(im):
    x=ImageOps.fit(Image.open(fixture).convert('RGB'),im.size)
    b=(5,5,59,59)
    return int(sum(ImageStat.Stat(ImageChops.difference(im.resize((64,64)),x.resize((64,64))).crop(b)).mean)/3)
def gate():
    rows=snapshot()
    assert any(k=='lab' and b[1]<300 for k,b,c in rows)
    return rows
def picker():
    raw=adb('exec-out','uiautomator','dump','/dev/tty')
    tree=ET.fromstring(raw[raw.index(b'<?xml'):raw.index(b'</hierarchy>')+12])
    img=screen();matches=[]
    for node in tree.iter('node'):
        a=node.attrib
        if not any(k in a['package'] for k in ('providers.media','photopicker','gallery','documentsui')):continue
        box=tuple(map(int,re.findall('[0-9]+',a['bounds'])))
        if len(box)!=4:continue
        x,y,w,h=box
        if 160<w-x<550 and 160<h-y<550:
            if score(img.crop(box))<14:matches.append(box)
    print('synthetic matches',len(set(matches)))
    if matches and len(set(matches))==1:
        x,y,w,h=matches[0]
        adb('shell','input','tap',str((x+w)//2),str((y+h)//2))
        time.sleep(1)
        print(gate()[:12])
def test(arg):
    if arg=='check':
        rows=gate();box=ui.one(rows,'Bild')
        print('JPEG mean pixel error',score(screen().crop(box)))
        b=ui.one(rows,'Play')
        uid=re.search(rb'userId=(\d+)',adb('shell','dumpsys','package',ui.PKG))
        if not uid:uid=re.search(rb'uid:(\d+)',adb('shell','cmd','package','list','packages','-U',ui.PKG))
        assert uid
        ui.tap(b);time.sleep(.35)
        audio=adb('shell','dumpsys','audio')
        print('playback started',any(uid[1] in l and b'started' in l.lower() for l in audio.splitlines()))
        print('audio share available',ui.PKG.encode() in adb('shell','cmd','package','query-activities','-a','android.intent.action.SEND','-t','audio/mp4','-p',ui.PKG))
    if arg=='prepare':
        gate()
        assert adb('shell','if [ -e '+target+' ]; then echo exists; else echo absent; fi').strip()==b'absent'
        adb('push',str(fixture),target)
        assert adb('exec-out','cat',target)==fixture.read_bytes()
        adb('shell','am','broadcast','-a','android.intent.action.MEDIA_SCANNER_SCAN_FILE','-d','file://'+target)
        time.sleep(1)
        ui.tap(ui.one(gate(),'Bild auswählen'));time.sleep(1.4)
        picker()
    if arg=='choose':picker()
    if arg=='clean':
        assert adb('exec-out','cat',target)==fixture.read_bytes()
        adb('shell','rm',target)
        adb('shell','am','broadcast','-a','android.intent.action.MEDIA_SCANNER_SCAN_FILE','-d','file://'+target)
        print('fixture removed',adb('shell','if [ -e '+target+' ]; then echo exists; else echo absent; fi').strip()==b'absent')
if __name__=='__main__':
    try:test(sys.argv[1])
    except Exception as e:print('STOP',type(e).__name__,e.__traceback__.tb_next.tb_lineno);sys.exit(1)

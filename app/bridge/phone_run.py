"""ADB actions against one USB phone, aggregate UI metadata only."""
import sys,time,re
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from android import ui,online
import xml.etree.ElementTree as ET
adb=ui.adb
def snapshot():
    ui.focus()
    raw=adb('exec-out','uiautomator','dump','/dev/tty')
    tree=ET.fromstring(raw[raw.index(b'<?xml'):raw.index(b'</hierarchy>')+12])
    rows=[]
    for node in tree.iter('node'):
        a=node.attrib
        if a['package']!=ui.PKG:continue
        box=list(map(int,re.findall('[0-9]+',a['bounds'])))
        if len(box)!=4:continue
        text=a.get('text','')
        desc=a.get('content-desc','')
        tag=next((k for k,opt in ui.labels.items() if any(v.lower() in [s.lower() for s in opt] for v in (text,desc))),'-')
        for s in ('Send','Senden','Bild senden','Send image','Attach','Bild auswählen','Image','Bild','Play','Abspielen','Voice message','Sprachnachricht','SGpublic19','SGprivate19','SGback19','SGreply19','SGagain19','SGlink19','Mesh','Online','Offline','Peers','Teilnehmer','Bluetooth'):
            if s.lower() in (text.lower(),desc.lower()):tag=s
        for token in ('749','862','583','SGback19','SGreply19','SGlink19'):
            if re.search(r'(?<!\w)'+token+r'(?!\w)',text+' '+desc):tag='fixture'+token
        if a['class'].endswith('EditText'):tag='synthetic' if text in ('SGback19','SGreply19','SGlink19') else 'draft' if text else 'empty'
        if a.get('clickable')=='true' or tag!='-':rows.append((tag,box,a.get('clickable')=='true'))
    return rows
def main(arg):
    if arg=='check':
        print('foreground',bool(re.search(rb'mCurrentFocus=[^\n]*com\.bitchat\.droid/',adb('shell','dumpsys','window'))),
              'bluetooth',adb('shell','settings','get','global','bluetooth_on').strip()==b'1',
              'locked',b'mShowingLockscreen=true' in adb('shell','dumpsys','window','policy'))
        return
    if arg=='send':
        rows=snapshot()
        ui.one(rows,'synthetic')
        ui.tap(ui.one(rows,'Senden'));time.sleep(.6)
    if arg=='open':
        adb('shell','monkey','-p',ui.PKG,'-c','android.intent.category.LAUNCHER','1');time.sleep(1)
    if arg=='back':ui.focus();adb('shell','input','keyevent','4');time.sleep(.6)
    if arg=='lab':ui.tap(online(ui.view()));time.sleep(.7)
    if arg.startswith('tap:'):
        x,y=map(int,arg.split(':')[1:])
        if not any(b[0]<=x<=b[2] and b[1]<=y<=b[3] and c for k,b,c in snapshot()):raise RuntimeError('invalid')
        ui.tap([x,y,x,y]);time.sleep(.6)
    if arg in ('SGback19','SGreply19','SGlink19'):
        rows=snapshot()
        token={'SGback19':'749','SGreply19':'862','SGlink19':'583'}[arg]
        assert any(t=='fixture'+token for t,b,c in rows)
        assert any(t==('Mesh' if arg=='SGback19' else 'lab') and b[1]<320 for t,b,c in rows)
        ui.tap(ui.one(rows,'empty'));time.sleep(.4);ui.focus()
        adb('shell','input','text',arg);time.sleep(.4)
        rows=snapshot()
        ui.one(rows,'synthetic')
        assert any(t==('Mesh' if arg=='SGback19' else 'lab') and b[1]<320 for t,b,c in rows)
        ui.tap(ui.one(rows,'Senden'));time.sleep(.5)
    print(snapshot()[:32])
if __name__=='__main__':
    try:main(sys.argv[1])
    except Exception as e:print('STOP',type(e).__name__);sys.exit(1)


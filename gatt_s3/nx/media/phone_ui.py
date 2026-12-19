"""One physical USB target. Whitelisted accessibility controls only. No UI dumps on disk."""
from pathlib import Path
import os,subprocess as sp,sys,re,xml.etree.ElementTree as ET
ADB=Path(os.environ['LOCALAPPDATA'])/'Android/Sdk/platform-tools/adb.exe'
PKG='com.bitchat.droid'
def adb(*args):
    p=sp.run([ADB,'-d',*args],capture_output=True,timeout=14)
    if p.returncode:raise RuntimeError('adb')
    return p.stdout
def focus():
    if adb('get-state').strip()!=b'device' or not re.search(rb'mCurrentFocus=[^\n]*com\.bitchat\.droid/',adb('shell','dumpsys','window')):
        raise RuntimeError('foreground')
labels={'info':['Info öffnen','Open about','Open About','bitchat','bitchat*'],
'back':['Zurück','Back','Navigate up','Schließen','Close'],
'record':['Sprachnotiz aufnehmen','Record voice','Record voice note'],
'ptt':['Live push-to-talk'],'lab':['Lab','@Lab'],'settings':['Einstellungen','Settings'],
'download':['Aktuelles Bild speichern','Save current image']}
def view():
    focus()
    raw=adb('exec-out','uiautomator','dump','/dev/tty')
    tree=ET.fromstring(raw[raw.index(b'<?xml'):raw.index(b'</hierarchy>')+12])
    rows=[]
    for node in tree.iter('node'):
        a=node.attrib
        if a['package']!=PKG:continue
        box=list(map(int,re.findall('[0-9]+',a['bounds'])))
        if len(box)!=4:continue
        tag=next((k for k,options in labels.items() if any(a.get(f,'').lower() in [s.lower() for s in options] for f in ('text','content-desc'))),None)
        if not tag and a.get('checkable')=='true':tag='toggle'
        if not tag and a.get('scrollable')=='true':tag='scroll'
        if not tag:
            for term in ('verbunden','online','offline','mesh','connected','favorit','direkt','nearby','active','aktiv','recent','privat','chats','blocked','teilnehmer','peers'):
                if term in a.get('text','').lower() and box[1]<960:tag=term;break
        if not tag and a.get('clickable')=='true' and box[1]<300:tag='header'
        if tag:rows.append((tag,box,a.get('checked')=='true'))
    return rows
def one(rows,k):
    items=[b for t,b,c in rows if t==k]
    if len(items)!=1:raise RuntimeError('ambiguous')
    return items[0]
def tap(b):
    focus()
    adb('shell','input','tap',str((b[0]+b[2])//2),str((b[1]+b[3])//2))

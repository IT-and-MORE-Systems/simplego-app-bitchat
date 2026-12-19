"""Navigate only to the unique online Lab in the foreground official app."""
from pathlib import Path
import sys,time
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'gatt_s3/nx/media'))
import phone_ui as ui

def online(rows):
    lo=ui.one(rows,'online')[3]
    hi=ui.one(rows,'offline')[1]
    return ui.one([(tag,b,c) for tag,b,c in rows if lo<b[1]<hi],'lab')

def open_chat(view,tap):
    rows=view()
    if not any(k=='online' for k,b,c in rows):
        header=[r for r in rows if r[0]=='header']
        if not header:raise RuntimeError('header')
        right=max(b[0] for _,b,_ in header)
        if right<=810:raise RuntimeError('layout')
        tap(ui.one([r for r in header if r[1][0]==right],'header'))
        time.sleep(.6)
        rows=view()
    tap(online(rows))
    time.sleep(.5)
    after=view()
    if any(k=='online' for k,b,c in after):raise RuntimeError('navigation')
    ui.one([(k,b,c) for k,b,c in after if b[1]<300],'lab')

def test():
    item=lambda k,y:(k,[40,y,140,y+20],False)
    rows=[item('online',200),item('lab',340),item('offline',550),item('lab',600)]
    steps=iter([rows,[item('lab',60)]])
    actions=[]
    open_chat(lambda:next(steps),actions.append)
    assert actions==[rows[1][1]]
    for bad in (rows[1:],rows+[item('lab',390)],rows[:1]+rows[2:]):
        try:online(bad)
        except RuntimeError:continue
        raise AssertionError
    print('PASS offline ADB navigation guards')

if __name__=='__main__':
    if sys.argv[1:]==['--test']:test()
    elif sys.argv[1:]==['--approved-usb-android']:
        try:open_chat(ui.view,ui.tap)
        except Exception:raise SystemExit('STOP Android target or UI unavailable or ambiguous') from None
    else:raise SystemExit('Explicit Android authorization required')

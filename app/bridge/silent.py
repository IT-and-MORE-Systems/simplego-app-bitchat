"""A single synthetic silence test only while the Android system blocks microphone input."""
from phone_run import *
def mic():
    return next(x.strip() for x in adb('shell','dumpsys','audio').splitlines() if b'mic mute FromSwitch=' in x)
def run():
    rows=snapshot()
    assert any(k=='lab' and b[1]<300 for k,b,c in rows)
    ui.one(rows,'Bild');ui.one(rows,'Play')
    b=ui.one(rows,'record')
    x=str((b[0]+b[2])//2);y=str((b[1]+b[3])//2)
    assert adb('shell','am','get-current-user').strip()==b'0'
    before=mic()
    assert before==b'mic mute FromSwitch=false FromRestrictions=false FromApi=false from system=false'
    assert b'is_enabled=false' in adb('shell','dumpsys','sensor_privacy')
    try:
        adb('shell','cmd','sensor_privacy','enable','0','microphone')
        time.sleep(1)
        muted=mic()
        print('system mute confirmed',b'from system=true' in muted)
        if b'from system=true' not in muted:return
        ui.focus()
        assert mic()==muted
        adb('shell','input','swipe',x,y,x,y,'2050')
        time.sleep(3)
        assert mic()==muted
        print('muted gesture finished')
    finally:
        adb('shell','cmd','sensor_privacy','disable','0','microphone')
        time.sleep(.8)
        print('initial mic state restored',mic()==before)
if __name__=='__main__':
    try:run()
    except Exception as e:print('STOP',type(e).__name__,e.__traceback__.tb_next.tb_lineno);sys.exit(1)

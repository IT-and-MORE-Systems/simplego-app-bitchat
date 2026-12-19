from phone_run import *
def bt():
    state=adb('shell','dumpsys','bluetooth_manager')
    if b'  state: ON\n' in state:return b'1'
    if b'  state: OFF\n' in state:return b'0'
    return None
def toggle(action):
    # Samsung svc may exit nonzero even on a completed transition.
    try:adb('shell','svc','bluetooth',action)
    except RuntimeError:pass
def run():
    ui.focus()
    assert bt()==b'1'
    try:
        toggle('disable')
        for i in range(24):
            if bt()==b'0':break
            time.sleep(.5)
        assert bt()==b'0'
        print('Bluetooth off',flush=True)
        time.sleep(24)
    finally:
        toggle('enable')
        for i in range(24):
            if bt()==b'1':break
            time.sleep(.5)
        print('Bluetooth restored',bt()==b'1',flush=True)
        assert bt()==b'1'
if __name__=='__main__':run()

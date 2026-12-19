"""Copy only the verified reference into a local Windows user vault."""
import sys,hmac
from pathlib import Path
D=Path(__file__).resolve().parent
M=D.parents[1]/'gatt_s3/nx/media'
sys.path.insert(0,str(M))
from protect import protect
from getpass import getpass
control=getpass("Independent negative reference (local only): ").replace(" ","")
phone=getpass("Independently verified Android reference (local only): ").replace(" ","")
key=bytes.fromhex(phone)
assert __debug__ and len(key)==len(bytes.fromhex(control))==32 and any(key) and not hmac.compare_digest(key,bytes.fromhex(control))
path=D/'android.dpapi'
if not path.exists():
    with path.open('xb') as stream:stream.write(protect(key))
assert hmac.compare_digest(protect(path.read_bytes(),True),key)
print("Android reference verified")

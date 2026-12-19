"""Prepare a fresh local pairing for a clean source build. Never publish the output."""
from pathlib import Path
import tempfile,sys,os
D=Path(__file__).resolve().parent
M=D.parents[1]/'gatt_s3/nx/media'
sys.path.insert(0,str(M))
from protect import protect
assert __debug__
vault=D/'pair.dpapi'
if not vault.exists():
    with vault.open('xb') as f:f.write(protect(os.urandom(32)))
key=protect(vault.read_bytes(),True)
assert len(key)==32
t=D/'local'
t.mkdir(exist_ok=True)
(t/'bridge_key.h').write_text('static const unsigned char bridge_key[32]={'+','.join(map(str,key))+'};\n')

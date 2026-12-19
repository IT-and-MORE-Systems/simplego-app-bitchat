"""Windows current-user protection for opaque application residue. Never logs data."""
import ctypes as c
from ctypes import wintypes as w
class Blob(c.Structure):
    _fields_=[("size",w.DWORD),("data",c.c_void_p)]
def protect(raw,reverse=False):
    data=c.create_string_buffer(raw)
    src=Blob(len(raw),c.addressof(data))
    dest=Blob()
    crypt=c.WinDLL("crypt32",use_last_error=True)
    release=c.WinDLL("kernel32").LocalFree
    release.argtypes=[c.c_void_p]
    release.restype=c.c_void_p
    call=crypt.CryptUnprotectData if reverse else crypt.CryptProtectData
    try:
        if not call(c.byref(src),None,None,None,None,1,c.byref(dest)):
            raise OSError(c.get_last_error())
        return c.string_at(dest.data,dest.size)
    finally:
        c.memset(c.addressof(data),0,len(raw))
        if dest.data:
            c.memset(dest.data,0,dest.size)
            release(dest.data)
if __name__=="__main__":
    import os
    block=os.urandom(11984)
    box=protect(block)
    assert protect(box,True)==block and box!=block
    try:protect(box[:-1],True)
    except OSError:print("DPAPI synthetic round trip and negative check passed")
    else:raise AssertionError

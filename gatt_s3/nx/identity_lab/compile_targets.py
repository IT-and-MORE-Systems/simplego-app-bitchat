"""Object-only IDF header checks using verified local app compilation databases."""
import ctypes as c
from pathlib import Path
import hashlib,json,subprocess,tempfile,os

LAB=Path(__file__).resolve().parent
import shutil
P4=Path(os.environ.get("P4_BUILD","p4-build"))
JOBS=[
    (None,None,None,Path(shutil.which("xtensa-esp32s3-elf-gcc") or "xtensa-esp32s3-elf-gcc")),
    (P4,"bcp4_lab","fdbdadda10b02430267d198718695427657a2bc422b4a734b7b5a886063e4c3a",Path(shutil.which("riscv32-esp-elf-gcc") or "riscv32-esp-elf-gcc"))]
def args(cmd):
    parser=c.windll.shell32.CommandLineToArgvW
    parser.argtypes=[c.c_wchar_p,c.POINTER(c.c_int)]
    parser.restype=c.POINTER(c.c_wchar_p)
    count=c.c_int()
    ptr=parser(cmd,c.byref(count))
    if not ptr:raise OSError()
    try:return list(ptr[:count.value])
    finally:c.windll.kernel32.LocalFree(c.cast(ptr,c.c_void_p))

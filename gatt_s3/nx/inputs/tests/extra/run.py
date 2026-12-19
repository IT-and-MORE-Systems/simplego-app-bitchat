#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the private TX queue tests on Linux without building ESP firmware."""
import argparse
from ctypes.util import find_library
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
COMP = HERE.parents[1] / "components" / "simplego_bitchat"


def run(sanitize):
    flags = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
             "-I", str(COMP / "private"), "-I", str(COMP / "include"),
             "-ffunction-sections", "-Wl,--gc-sections", "-DBC_HOST_SODIUM_ABI"]
    if sanitize:
        flags.extend(["-O1", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                      "-fno-sanitize-recover=all", "-no-pie"])
    sodium = find_library("sodium")
    link = "-l:" + sodium if sodium and sodium.startswith("libsodium.so") else "-lsodium"
    sources = [str(HERE / "test_tx.c"), *map(str, sorted((COMP / "src").glob("*.c")))]
    with tempfile.TemporaryDirectory() as work:
        target = Path(work) / "test_tx"
        subprocess.run([os.environ.get("CC", "cc"), *flags, *sources, "-lz", link,
                        "-o", str(target)], check=True)
        subprocess.run([str(target)], check=True, timeout=15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sanitize", action="store_true")
    run(parser.parse_args().sanitize)

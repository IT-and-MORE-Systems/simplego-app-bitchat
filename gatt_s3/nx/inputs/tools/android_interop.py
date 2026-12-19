#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run a Linux pipe-only interop check using pinned public Android sources."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "java"
SOURCE = "app/src/main/java/com/bitchat/android/noise/southernstorm"


def check():
    if len(sys.argv) != 3 or not sys.argv[1]:
        raise SystemExit("Supply ANDROID_TREE with the pinned Android checkout")
    upstream = Path(sys.argv[1]).resolve() / SOURCE
    peer = Path(sys.argv[2]).resolve(strict=True)
    manifest = json.loads((HARNESS / "sources.json").read_text(encoding="utf-8"))
    if len(manifest) != 29:
        raise SystemExit("Invalid source list")
    with tempfile.TemporaryDirectory() as temp:
        out = Path(temp)
        sources = []
        for relative, expected in manifest.items():
            raw = (upstream / relative).read_bytes()
            blob = b"blob %d\0" % len(raw) + raw
            if hashlib.sha1(blob, usedforsecurity=False).hexdigest() != expected:
                raise SystemExit("Source revision mismatch")
            source = out / relative
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_bytes(raw)
            sources.append(str(source))
        subprocess.run(["java", "-m", "jdk.compiler/com.sun.tools.javac.Main", "-proc:none",
                        "-encoding", "UTF-8", "-classpath", str(out), "-d", str(out),
                        *sources, str(HARNESS / "ChannelCheck.java")],
                       check=True, timeout=60, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        subprocess.run(["java", "-cp", str(out), "ChannelCheck", str(peer)],
                       check=True, timeout=45)


if __name__ == "__main__":
    try:
        check()
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit("Android provider check failed. Verify the source tree, JDK and C peer.")

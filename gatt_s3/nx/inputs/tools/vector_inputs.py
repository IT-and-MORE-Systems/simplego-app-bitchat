#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pass only the pinned public XX test scalars to a Linux host-test pipe."""

import hashlib
import os
import re
import stat
import sys
import termios

# Exact bytes of bitchatTests/Noise/NoiseTestVectors.json at iOS v2.2.2.
# Refuse unknown input before selecting a single scalar.
SIZE = 4432
DIGEST = "9ff85f460aa1db3d69b3289560be31aa844cf850edc9d4c4650bdc7a9152c00b"
ORDER = (b"init_static", b"init_ephemeral", b"resp_static", b"resp_ephemeral") * 2
FIELD = re.compile(rb'"((?:init|resp)_(?:static|ephemeral))"\s*:\s*"([0-9a-f]{64})"')
HEX = b"0123456789abcdef"


def extract():
    if not stat.S_ISFIFO(os.fstat(1).st_mode):
        return False
    if os.isatty(0) and termios.tcgetattr(0)[3] & termios.ECHO:
        return False
    source = bytearray(SIZE + 1)
    scalars = bytearray(32 * len(ORDER))
    try:
        # Keep key-bearing data in mutable buffers. Reject truncations,
        # additional bytes and edits, including changes to line endings.
        view = memoryview(source)
        used = 0
        while used < len(source):
            count = os.readv(0, [view[used:]])
            if not count:
                break
            used += count
        if used != SIZE or hashlib.sha256(view[:used]).hexdigest() != DIGEST:
            return False
        index = 0
        for match in FIELD.finditer(source):
            if index >= len(ORDER) or match.group(1) != ORDER[index]:
                return False
            start = match.start(2)
            for i in range(32):
                pos = start + i * 2
                scalars[index * 32 + i] = HEX.index(source[pos]) * 16 + HEX.index(source[pos + 1])
            index += 1
        if index != len(ORDER):
            return False
        return os.write(1, scalars) == len(scalars)
    finally:
        source[:] = bytes(len(source))
        scalars[:] = bytes(len(scalars))


if __name__ == "__main__":
    try:
        success = extract()
    except (OSError, ValueError, termios.error, KeyboardInterrupt):
        success = False
    if not success:
        sys.exit("Vector input rejected. Use the pinned fixture and a pipe to the test runner.")

#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Extract only public synthetic packet fixtures for the host parser fuzzer."""

import argparse
from pathlib import Path
import re


def fixture(source: str, symbol: str) -> bytes:
    """Read the fixed C array syntax without evaluating source or macros."""
    found = re.search(
        rf"^static const uint8_t {re.escape(symbol)}\[\] = \{{([^}}]*)\}};",
        source,
        re.MULTILINE,
    )
    if not found or not re.fullmatch(r"(?:\s*0x[0-9a-fA-F]{2},)+\s*", found[1]):
        raise SystemExit("public fixture missing or malformed")
    return bytes(int(token, 16) for token in found[1].split(",") if token.strip())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    destination = parser.parse_args().destination
    header = Path(__file__).resolve().parents[1] / "tests" / "apple_vectors.h"
    source = header.read_text(encoding="utf-8")
    seeds = {
        f"{prefix}{i}": fixture(source, f"{prefix}{i}")
        for prefix in ("raw", "pad", "wire", "relay", "pre")
        for i in range(3)
    }

    # Match the two synthetic positive payload cases in fuzz/smoke.c.
    base = seeds["raw0"]
    if len(base) < 22 or base[:2] != b"\x01\x02" or base[11] != 0:
        raise SystemExit("unexpected public frame layout")

    def frame(kind: int, body: bytes) -> bytes:
        return base[:1] + bytes([kind]) + base[2:12] + len(body).to_bytes(2, "big") + base[14:22] + body

    noise = fixture(source, "sample_pk")
    signing = fixture(source, "signing_pk")
    fragment_id = fixture(source, "sample_id")
    if (len(noise), len(signing), len(fragment_id)) != (32, 32, 8):
        raise SystemExit("unexpected public fixture lengths")
    seeds["announce"] = frame(1, b"\x01\x01X\x02\x20" + noise + b"\x03\x20" + signing)
    seeds["fragment"] = frame(0x20, fragment_id + b"\x00\x00\x00\x01\x02" + base)

    destination.mkdir(parents=True, exist_ok=True)
    for name, packet in seeds.items():
        (destination / f"seed-{name}").write_bytes(packet)
    print(f"public seeds={len(seeds)}")


if __name__ == "__main__":
    main()

# Legal documents and third-party components

## Documents

| Document | Content |
|---|---|
| [LICENSE](../LICENSE) | GNU AGPL-3.0, the licence of this repository |
| [DISCLAIMER.md](DISCLAIMER.md) | Liability disclaimer (English, German) |
| [TRADEMARK.md](TRADEMARK.md) | Third-party trademarks (English, German) |
| [SECURITY.md](../SECURITY.md) | How to report a vulnerability |

## Licence of this repository

AGPL-3.0-only. Source files carry an SPDX identifier. Licence texts of bundled material are in [app/licenses](../app/licenses).

## Third-party components

| Component | Licence | AGPL-3.0 compatible | Where | Source |
|---|---|---|---|---|
| LVGL 9.6.1 | MIT | yes | user interface, not bundled (supplied by the builder via LVGL_DIR) | https://github.com/lvgl/lvgl |
| TJpgDec R0.03 (ChaN) | permissive custom licence, text in app/licenses/TJpgDec.txt | yes (permissive, notice kept) | JPEG decoder | https://elm-chan.org/fsw/tjpgd/ |
| Inter (font) | SIL OFL 1.1 | yes | font sources | https://github.com/rsms/inter |
| Space Grotesk (font) | SIL OFL 1.1 | yes | font sources | https://github.com/floriankarsten/space-grotesk |
| ESP-IDF 6.1.1 (incl. NimBLE, FreeRTOS, mbedTLS) | Apache-2.0 | yes (Apache-2.0 is compatible with GPLv3 and AGPLv3) | external prerequisite, not bundled | https://github.com/espressif/esp-idf |
| espressif/libsodium 1.0.22 | ISC (libsodium) | yes | component dependency, fetched at build | https://github.com/jedisct1/libsodium |
| espressif/zlib 1.4.0 | zlib licence | yes | component dependency, fetched at build | https://github.com/madler/zlib |
| espressif/esp_hosted 3.1.0 | Apache-2.0 (Linux kernel module files GPL-2.0-only, not used here) | yes | P4 only, fetched at build | https://github.com/espressif/esp-hosted-mcu |
| FFmpeg 8.1.1 | LGPL-2.1+ or GPL, depending on the build | not linked into firmware; Windows host tool only | external prerequisite for the Windows build | https://ffmpeg.org |
| Python, MinGW-w64, Pillow, pyelftools | PSF, GPL with runtime exception, HPND, MIT | build and test tools, not distributed | external prerequisites | see each project |

## Protocol

Bitchat is a third-party project and protocol. This repository implements a compatible client for interoperability only. See [TRADEMARK.md](TRADEMARK.md).

## Verification

Versions come from [BUILD.md](../BUILD.md) and the licence files in [app/licenses](../app/licenses). Checked on 2026-12-19 against the upstream licences. If you find an error, open an issue.

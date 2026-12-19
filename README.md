<p align="center"><img src=".github/assets/simplego_app_bitchat_banner.png" alt="SimpleGo Bitchat" width="100%"></p>

<h1 align="center">SimpleGo Bitchat</h1>

<p align="center">
  <strong>A Bluetooth mesh messaging App for SimpleGo Phone.</strong><br>
  Public and private text, voice notes and images over BLE, on dedicated hardware.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/version-0.1.0--alpha-orange.svg" alt="Version">
  <img src="https://img.shields.io/badge/platform-ESP32--S3%20%7C%20ESP32--P4-lightgrey.svg" alt="Platform">
  <a href="https://simplego.dev"><img src="https://img.shields.io/badge/web-simplego.dev-blue.svg" alt="Website"></a>
</p>

---

## What it is

SimpleGo Bitchat is an App for the SimpleGo Phone (ESP32-P4). It talks to the Bitchat BLE mesh and is built to interoperate with the official Bitchat Android app. Bitchat is a third-party project and protocol; we are not affiliated with it (see [docs/TRADEMARK.md](docs/TRADEMARK.md)).

## State, in plain words

Alpha. It works with real hardware on the lab setup: an ESP32-S3 (T-Deck Plus) as BLE bridge, a Windows application, and the official Bitchat Android 2.2.0. In that run, public and private text, an image and a voice note went both ways, and the connection recovered after a Bluetooth restart.

**Not done yet:**

- The P4 build is not yet part of the Phone launcher. Production storage and policy are not bound, and it has not been linked and measured on the target.
- The S3 lab identity is volatile across resets.
- The Windows side supports one pinned private peer.
- Multi-hop operation and iOS are not part of the verified baseline.
- Text limits: 255 UTF-8 bytes private, 1,024 public. JPEG and M4A: 15 KiB.
- It has not been security-audited.

## Supported devices

| Role | Device |
|---|---|
| BLE bridge (lab) | LilyGo T-Deck Plus (ESP32-S3) |
| App host (target) | SimpleGo Phone (ESP32-P4, Bluetooth through ESP32-C6 Hosted HCI) |
| Lab host | Windows PC with a COM port provider |
| Interop peer | Official Bitchat Android 2.2.0 |

## Build

See [BUILD.md](BUILD.md). It needs ESP-IDF 6.1.1, Python 3.13 and LVGL 9.6.1. The repository is a source distribution: local SDKs, the Phone UI tree, signing material and pairing files are not included.

## Documentation

| Document | Content |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Parts, data flow, trust boundaries |
| [docs/OVERVIEW.md](docs/OVERVIEW.md) | Technical overview and verified baseline |
| [BUILD.md](BUILD.md) | Build and verification |
| [docs/LEGAL.md](docs/LEGAL.md) | Legal documents and third-party licences |
| [docs/DISCLAIMER.md](docs/DISCLAIMER.md) | Disclaimer (EN/DE) |
| [docs/TRADEMARK.md](docs/TRADEMARK.md) | Trademarks (EN/DE) |
| [SECURITY.md](SECURITY.md) | Reporting vulnerabilities |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |

## License

| Part | Licence |
|---|---|
| Software | [GNU AGPL-3.0](LICENSE) |
| Third-party components | see [docs/LEGAL.md](docs/LEGAL.md) |

## Acknowledgments

[Bitchat](https://github.com/permissionlesstech/bitchat) for the protocol, [LVGL](https://lvgl.io), [Espressif](https://www.espressif.com) (ESP-IDF, NimBLE, ESP-Hosted), [libsodium](https://libsodium.org), [TJpgDec](https://elm-chan.org/fsw/tjpgd/), Inter and Space Grotesk fonts.

---

<p align="center">
  <i>SimpleGo is an independent open-source project by IT &amp; MORE Systems, Recklinghausen, Germany.</i><br>
  <i>Bitchat is a third-party project and protocol, named here only to describe interoperability.</i><br>
  <i>It is not affiliated with or endorsed by any third party. See <a href="docs/DISCLAIMER.md">docs/DISCLAIMER.md</a> for full legal notices.</i>
</p>

<p align="center"><strong>SimpleGo - Encrypted messaging on dedicated hardware.</strong></p>

# Architecture

SimpleGo Bitchat is a BLE mesh messaging App. It is split into a shared service, a user interface, and two host environments.

## Parts

| Part | Path | Runs on | Task |
|---|---|---|---|
| Service component `simplego_bitchat` | gatt_s3/nx/inputs/components/simplego_bitchat | S3 and P4 | Packet handling, Noise sessions, assembly, media |
| Media overlay | gatt_s3/nx/media | S3 | JPEG and M4A handling, limits |
| S3 bridge | app/bridge | ESP32-S3 (T-Deck Plus) | Native NimBLE peripheral and a USB console to the host |
| Windows application | app/desktop.c, app/live.py | Windows PC | LVGL page, COM-port provider, native file picker |
| P4 adapter | app/phone_adapter.c, app/p4 | ESP32-P4 (SimpleGo Phone) | Same controller with a host-owned lifecycle, Hosted HCI |
| LVGL page | app/page.c, app/app.c | Windows and P4 | Participant list, history, drafts, attachments |

## Data flow

1. A BLE peer sends a packet. The S3 bridge (or the P4 with Hosted HCI to the ESP32-C6) receives it.
2. The service component parses it, checks it and runs it through the Noise session.
3. The App layer shows public and private text, and media, in the LVGL page.
4. Outgoing text and media take the reverse path. Private media is carried in an encrypted 0x11 packet with inner 0x20 media. There is no plaintext fallback.

On the P4 the Phone owns SDIO and Wi-Fi. The App only uses the Bluetooth path through Hosted HCI, which runs on the C6 coprocessor.

## Trust boundaries

- **BLE air interface:** untrusted. Every packet is bounded and validated before use.
- **Peers:** private text and media require authenticated peer state, capability bit 8 and a current Noise proof.
- **Windows host and USB console:** the Windows application talks to one pinned S3 over one COM provider. Pairing files are local and protected with Windows DPAPI. They are never part of this repository.
- **Phone launcher:** owns the lifecycle, storage and policy.

## What is not here

Production storage and policy binding on the P4, the Phone launcher integration, multi-hop operation and iOS are outside the verified baseline. See the [README](../README.md).

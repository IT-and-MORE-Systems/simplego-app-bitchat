# SimpleGo Bitchat

Source snapshot of the LVGL application, Windows COM-port provider, ESP32-S3 bridge and ESP32-P4 Hosted integration. See the [build guide](../BUILD.md), [Phone integration contract](../app/README.md), [USB provider](../app/bridge/README.md) and [sanitized test record](../app/connected/LIVE.md).

## Architecture

- The LVGL page in [app/page.c](../app/page.c) uses the SimpleGo Phone theme, navigation and fonts. [app/app.c](../app/app.c) owns the participant list, bounded history, drafts, attachment lifecycle and delivery transitions. One producer posts events to the UI task. The transport is independent of SimpleX.
- The [Windows application](../app/desktop.c) selects exactly one provider at link time. The preview has synthetic peers and media. The live application starts disconnected, uses only the configured port and never links the preview. The USB worker carries sequenced AES-GCM frames with a session cookie. The device lease expires after eight seconds without traffic. Loss of USB leaves OFF unconfirmed. Never replay an uncertain send.
- [S3](../app/bridge/main.c) uses the shared [service](../gatt_s3/nx/inputs/components/simplego_bitchat), the [media overlay](../gatt_s3/nx/media/overlay_src), the native NimBLE peripheral and the USB console. One incoming Android connection carries writes and notifications. A route change clears peer state and requires a fresh authenticated session. The authorized Android reference is separate from the USB pairing secret.
- [P4](../app/phone_adapter.c) uses the same controller with a host-owned lifecycle and [Hosted HCI](../gatt_s3/nx/inputs/components/simplego_bitchat/port/bc_hosted.inc). The Phone owns SDIO, Wi-Fi, sealed storage and resource admission. Bitchat stops its own service. [Media callbacks](../app/media_port.c) use bounded handles. The host must clear display buffers on lock.
- Private media requires authenticated peer state, capability bit 8 and current Noise proof. An encrypted 0x11 packet carries inner 0x20 media. No plaintext fallback. Public submission and media handoff do not mean the recipient read the content.

## Verified baseline

The prior lab run used the 723,776-byte application on a T-Deck Plus and official Bitchat Android 2.2.0. The earlier 730,000-byte image was a fixture console. The [pre-installation audit](../app/bridge/candidate.json) records the build before deployment. The [comparison receipt](../app/connected/COMPARE_OK.json) and [completion receipt](../app/connected/FINISHED.json) record the subsequent installation.

[Participant](../app/connected/participant.jpg) · [Public exchange](../app/connected/public.jpg) · [Private exchange](../app/connected/private.jpg) · [Media](../app/connected/both-directions.jpg) · [Decoded test image](../app/connected/jpeg.jpg) · [Reconnection](../app/connected/reconnect-reply.jpg) · [OFF](../app/connected/off.jpg)

The previous offline integration run passed 470 checks with 10 released handles. Eight consecutive adapter runs passed. Source packaging did not repeat hardware tests.

## Remaining work

- Integrate the P4 archive into the Phone launcher, bind production storage and policy, link and measure on target. The [RV32 audit](../app/p4/audit.json) recorded 87,544 external static bytes. Archive size is not flash usage.
- The S3 lab identity is volatile across resets. The COM-port provider supports one pinned private peer. Multi-hop operation and iOS are outside this verified baseline.
- Private text is limited to 255 UTF-8 bytes and public text to 1,024. JPEG and M4A are limited to 15 KiB. Windows selects existing voice files. The return voice test used system-muted silence.
- Bulk automated text insertion did not populate the desktop composer. Individual key events worked. The bridge confirms released grants at OFF but does not export live heap or stack measurements.
- Only sanitized evidence and synthetic fixtures belong in Git. Never publish device identities, local pairing files, private captures, firmware binaries, memory dumps or backup material.

License and third-party notices are in [LICENSE](../LICENSE) and [app/licenses](../app/licenses).

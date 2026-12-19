# COM6 application test · Android 2.2.0

One application write, 723776-byte image. Encrypted backup was reopened and compared before writing. Full comparison of 733184 bytes and the partition table passed. See BACKUP_OK.json, COMPARE_OK.json and FINISHED.json.

The Windows UI used the real LVGL page, COM6 provider and native file picker. ADB operated the official phone UI. No diagnostic chat injection. Screenshots mask the Android nickname.

- One pinned Android participant. Public text was visible at both endpoints. Private text reached delivered and read, with a matching reply.
- Noise and media confirmed. Android displayed the synthetic JPEG (mean RGB difference 2 on a scaled interior crop) and started audio playback according to the Android audio service. The Android picker returned the verified test image and LVGL decoded it. The Android recorder returned a voice note with system microphone mute confirmed before and after the gesture. LVGL playback was invoked without a decode error. No captured environmental audio was needed.
- Android Bluetooth control returned a nonzero shell exit. The actual radio restart was corroborated by the Bluetooth uptime and the visible offline transition. Without restarting the Windows app or T-Deck the same contact reappeared. The UI cleared prior authentication, established fresh Noise and displayed read status and a new reply.
- Temporary image removed. System microphone mute and Bluetooth restored. The explicit Mesh stop reached authenticated OFF. This requires released BLE ownership, zero internal grants, only the resident USB console reservation externally, no broker faults and no pending service. No live heap or stack byte counters exist in this USB protocol. Windows private bytes and handle counts are in process.jsonl. Process exited and COM6 closed.
- The Windows composer accepted individual key events. Bulk automated text insertion did not populate it. Media submission alone is not a read receipt.


# Build and verification

Run from the repository root. This is a source distribution. Local SDKs, the private SimpleGo Phone UI tree, signing material, developer-specific executables and build databases are excluded. The build entry points use environment paths instead of the original workstation paths. Packaging changes have not been independently rebuilt on a clean machine.

## Dependencies

| Area | Baseline |
| --- | --- |
| S3 / P4 | ESP-IDF 6.1.1, Espressif GCC 15.2.0 (20251204), four assembly slots and four sessions |
| Component | 0.3.0, espressif/libsodium 1.0.22~1, espressif/zlib 1.4.0, espressif/esp_hosted 3.1.0 on P4 |
| UI | LVGL 9.6.1, SimpleGo Phone navigation, theme, Inter and Space Grotesk font sources, bundled TJpgDec |
| Windows | Python 3.13, MinGW GCC 13.2.0 with ar and windres, FFmpeg 8.1.1, system BCrypt and DPAPI |
| Android | Official Bitchat 2.2.0, platform-tools 37.0.0, Pillow 12.3.0 for synthetic image comparison |
| Host tests | Linux C11, make, pthreads, zlib, libsodium.so.23, ASan and UBSan. P4 audit uses pyelftools |

Set LVGL_DIR to the LVGL source root, SIMPLEGO_UI to SimpleGo/devices/esp32p4_jc4880/ui, IDF_PATH to the IDF checkout and P4_BUILD to a configured four-slot P4 build directory containing config/sdkconfig.h. Keep these paths outside Git. Use the actual matching Phone sources. The config must provide the navigation header dependencies. Use normal Python with assertions enabled.

## Serial port setting (Windows application)

The live application has no built-in port. Set it before you start it, either with an environment variable or with a local file that Git ignores:

```powershell
$env:SIMPLEGO_BITCHAT_PORT = 'COM3'      # your T-Deck's port, form COM1 to COM255
# or, in the working directory: a file bitchat_port.local with the line COM3
```

## Windows

- Run `python -B app/desktop.py` for the offline preview and its headless LVGL test.
- Run `python -B app/live.py --mock` for the hardware-free USB protocol and device buffer tests.
- Run `python -B app/live.py` to build SimpleGo-Bitchat-Live.exe and run its offline preflight. Preflight requires the two local DPAPI files. Generated codec.h contains the local FFmpeg path. Keep the executable local.
- The current authorized workstation already has its pairing. Do not regenerate or overwrite it. A new workstation needs separate provisioning. On a fresh Windows build host, `python -B app/bridge/pair_local.py` prepares a local random USB secret and private include. `python -B app/bridge/pin.py` imports a separately verified Android reference and checks a distinct negative reference with hidden input. Neither value belongs in a command line or commit. A fresh pairing does not authenticate to an already installed image.

## S3 source build

Use an activated IDF 6.1.1 environment with the pinned components available. The project lives in gatt_s3/nx/inputs/examples/bitchat_demo. Copy the reviewed configuration to an ignored location and select the overlay explicitly. The overlay selects the bridge main and worker, the private-media sources and the corrected USB timing monitor. Without BC_APP_BRIDGE the overlay selects the older diagnostic console.

```powershell
$root = (Get-Location).Path.Replace('\','/')
$media = "$root/gatt_s3/nx/media"
$project = "$root/gatt_s3/nx/inputs/examples/bitchat_demo"
$bridge = "$root/app/bridge"
Copy-Item "$media/sdkconfig.s3" "$project/sdkconfig" -ErrorAction Stop
idf.py -C $project -B "$project/build" -DIDF_TARGET=esp32s3 "-DCMAKE_PROJECT_bitchat_demo_INCLUDE=$media/overlay.cmake" "-DBC_APP_BRIDGE=$bridge" "-DBC_KEY_DIR=$bridge/local" build
```

The local header is needed only for a source build and must stay private. The binary and intermediate objects embed the pairing secret. A fresh build has a different hash. The historical [candidate relink script](app/bridge/candidate.py) instead requires the exact pinned local 730,000-byte build, archives, Ninja files and compile database under gatt_s3/nx/media/out/esp32s3-4/build. Those are deliberately excluded. No build step installs firmware.

## P4 and host tests

Use `python -B app/phone_build.py` with the RISC-V toolchain on PATH and a matching P4_BUILD containing compile_commands.json with the component worker and toolchain/cflags. The packaging recipe uses the source list in place of local intermediate objects. The archive still needs the Phone owner's final link. See [integration details](app/README.md).

On Linux run `make -C gatt_s3/nx/inputs test`, the adapter and extra run.py scripts under its tests directory, and `python3 -B app/integration.py` after creating app/build. Public interoperability vectors and Android source comparisons require the separate matching upstream references. The checked-in synthetic color bars and tone are the only media fixtures.

## ADB

`python -B app/bridge/android.py --test` tests navigation guards offline. Other ADB actions need explicit authorization, one USB phone and the foreground official app. The recorded controls assume German labels and the tested layout. phone_run.py uses synthetic tokens, transfer_ui.py verifies the selected image, silent.py requires system microphone mute and restores it, and reconnect.py verifies the actual Bluetooth state. Review the current UI and settings before each operation. Never use them on personal conversations or run them as unattended build steps.

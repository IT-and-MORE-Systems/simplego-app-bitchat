#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Host-only console and profile checks. Never invokes ESP-IDF or a device."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import build_demo as demo


def test_profiles(tmp):
    checks = 0
    for target in demo.TARGETS:
        for full in (False, True):
            dest = tmp / (target + str(int(full)))
            demo.stage(dest, target, full)
            try:
                demo.stage(dest, target, full)
            except FileExistsError:
                checks += 1
            else:
                raise RuntimeError("Stage unexpectedly replaced a build")
            resolved = (dest / "sdkconfig.defaults").read_text(encoding="utf-8")
            resolved += f'CONFIG_IDF_TARGET="{target}"\n'
            resolved += 'CONFIG_LOG_DEFAULT_LEVEL=0\nCONFIG_LOG_MAXIMUM_LEVEL=0\n'
            resolved += 'CONFIG_BT_NIMBLE_LOG_LEVEL=4\n'
            if target == 'esp32p4':
                resolved += 'CONFIG_ESP_HOSTED_HOST_FEAT_BT_READY=y\n'
                resolved += 'CONFIG_ESP_HOSTED_HOST_FEAT_WIFI_READY=y\n'
                guard = ('BT_CONTROLLER_DISABLED', 'y', 'n')
            else:
                resolved += 'CONFIG_BT_CTRL_SLEEP_MODE_EFF=0\n'
                guard = ('BT_CTRL_MODEM_SLEEP', 'n', 'y')
            cfg = dest / "sdkconfig"
            cfg.write_text(resolved, encoding="utf-8")
            demo.resolved(cfg, target, full)
            checks += 1
            legacy = "\n# Deprecated options for backward compatibility\n"
            alias = "CONFIG_ESP32_WIFI_STATIC_RX_BUFFER_NUM=10\n"
            cfg.write_text(resolved + legacy + alias * 2, encoding="utf-8")
            demo.resolved(cfg, target, full)
            checks += 1
            for extra in (alias * 2, legacy + alias + alias.replace("10", "11"),
                          legacy + "CONFIG_SGBC_SERVICE=y\n"):
                cfg.write_text(resolved + extra, encoding="utf-8")
                try:
                    demo.resolved(cfg, target, full)
                except ValueError:
                    checks += 1
                else:
                    raise RuntimeError("Unexpected duplicate was accepted")
            for key, old, new in (guard, ("BT_NIMBLE_NVS_PERSIST", "n", "y"),
                                  ("WIFI_RMT_NVS_ENABLED", "n", "y"),
                                  ("BT_NIMBLE_ROLE_CENTRAL", "y", "n"),
                                  ("LOG_MAXIMUM_LEVEL", "0", "1")):
                cfg.write_text(resolved.replace(f"CONFIG_{key}={old}\n", f"CONFIG_{key}={new}\n"),
                               encoding="utf-8")
                try:
                    demo.resolved(cfg, target, full)
                except SystemExit as exc:
                    if key not in str(exc):
                        raise
                    checks += 1
                else:
                    raise RuntimeError("Altered profile was accepted")
    print(f"demo-config: {checks} checks over 4 synthetic build profiles", flush=True)


def test_console(tmp):
    for header in ("sdkconfig.h", "esp_bt.h", "esp_heap_caps.h", "esp_timer.h", "freertos/FreeRTOS.h",
                   "freertos/task.h", "psa/crypto.h", "sodium.h",
                   "nimble/nimble_port.h", "nimble/nimble_port_freertos.h"):
        h = tmp / header
        h.parent.mkdir(parents=True, exist_ok=True)
        h.touch()
    cc = os.environ.get("CC", "cc")
    flags = ["-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O1", "-g",
             "-I" + str(tmp), "-I" + str(demo.ROOT / "components/simplego_bitchat/include")]
    if "--sanitize" in sys.argv[1:]:
        flags.extend(["-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                      "-fno-omit-frame-pointer", "-no-pie"])
    output = tmp / "console"
    kit = demo.ROOT.parents[2] / "SimpleGo_Bitchat_S3_Memory_Offline_Verification"
    mocks = kit / "tests"
    sys.path.insert(0, str(kit / "tools"))
    import stage
    meter = tmp / "meter.o"
    subprocess.run([cc, *flags, "-DBM_HOST_TEST", "-include", mocks / "doubles.h",
                    "-c", HERE.parent / "main/bc_meter.c", "-o", meter], check=True)
    subprocess.run([cc, *flags, str(HERE / "console.c"), demo.ROOT/"components/simplego_bitchat/src/bc_diag.c", meter, mocks / "controller.c",
                    mocks / "port.c", *["-Wl,--wrap=" + f for f in stage.WRAP],
                    "-o", str(output), "-l:libsodium.so.23"],
                   check=True)
    subprocess.run([str(output)], check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as working:
        folder = Path(working)
        test_profiles(folder)
        test_console(folder)

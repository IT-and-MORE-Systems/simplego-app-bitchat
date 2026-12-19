#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated configuration and build for a native S3 demo or a P4 link check."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TARGETS = ("esp32s3", "esp32p4")


def settings(target, full):
    """Combine the two distributed files before IDF resolves dependencies."""
    cfg = {}
    for filename in ("sdkconfig.defaults", "sdkconfig.defaults." + target):
        for line in (HERE / filename).read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            name, value = line.split("=", 1)
            if name in cfg or not re.fullmatch("CONFIG_[A-Z0-9_]+", name):
                raise ValueError("Invalid default or duplicate option")
            cfg[name] = value
    if full:
        cfg["CONFIG_SGBC_SESSIONS"] = cfg["CONFIG_SGBC_ASSEMBLY_SLOTS"] = "8"
    return cfg


def resolved(config, target, full):
    """Inspect derived values as well as requested choices, without printing values."""
    cfg = {}
    legacy = False
    aliases = {}
    for line in config.read_text(encoding="utf-8-sig").splitlines():
        if line == "# Deprecated options for backward compatibility":
            legacy = True
        elif line == "# End of deprecated options":
            legacy = False
        # IDF 6.1.1 emits the same legacy Wi-Fi aliases for native and remote
        # Wi-Fi. Accept only identical aliases inside the deprecated block.
        if legacy and line.startswith(("CONFIG_ESP32_WIFI_", "CONFIG_WPA_")) and "=" in line:
            key, value = line.split("=", 1)
            if key in aliases:
                if aliases[key] != value:
                    raise ValueError("Conflicting deprecated sdkconfig alias")
                continue
            aliases[key] = value
        if line.startswith("CONFIG_") and "=" in line:
            key, value = line.split("=", 1)
            if key in cfg:
                raise ValueError("Repeated sdkconfig setting")
            cfg[key] = value
    slots = "8" if full else "4"
    required = dict(IDF_TARGET='"' + target + '"', LOG_DEFAULT_LEVEL="0", LOG_MAXIMUM_LEVEL="0",
                    SGBC_WORKER_STACK="8192", SGBC_ASSEMBLY_SLOTS=slots,
                    SGBC_ASSEMBLIES_PER_SENDER="2", SGBC_SESSIONS=slots,
                    BT_NIMBLE_LOG_LEVEL="4", BT_NIMBLE_MAX_CONNECTIONS="3",
                    BT_NIMBLE_ATT_PREFERRED_MTU="517", BT_NIMBLE_TRANSPORT_EVT_SIZE="257")
    enabled = """
        SGBC_SERVICE BT_ENABLED BT_NIMBLE_ENABLED BT_NIMBLE_ROLE_CENTRAL
        BT_NIMBLE_ROLE_PERIPHERAL BT_NIMBLE_ROLE_BROADCASTER BT_NIMBLE_ROLE_OBSERVER
        BT_NIMBLE_GATT_CLIENT BT_NIMBLE_GATT_SERVER BT_NIMBLE_MEM_ALLOC_MODE_EXTERNAL
        SPIRAM SPIRAM_USE_MALLOC ESP_SYSTEM_PANIC_SILENT_REBOOT ESP_COREDUMP_ENABLE_TO_NONE
        BOOTLOADER_LOG_LEVEL_NONE
    """
    disabled = """
        HEAP_ABORT_WHEN_ALLOCATION_FAILS BT_BLUEDROID_ENABLED BT_NIMBLE_GATT_CACHING BT_NIMBLE_NVS_PERSIST
        BT_NIMBLE_SECURITY_ENABLE BT_NIMBLE_TRANSPORT_UART BT_NIMBLE_MEM_DEBUG
        BT_HCI_LOG_DEBUG_EN BT_LE_CONTROLLER_LOG_ENABLED BT_LOG_CRITICAL_ONLY
        BLE_LOG_ENABLED BT_HCI_LOG_INSIGHTS_ENABLE BT_CTRL_LE_LOG_EN BT_CTRL_LE_HCI_LOG_EN
        BT_CTRL_LE_LOG_SPI_OUT_EN BT_BLE_LOG_SPI_OUT_ENABLED BT_CTRL_LE_LOG_STORAGE_EN
        ESP_PHY_CALIBRATION_AND_DATA_STORAGE ESP_WIFI_NVS_ENABLED WIFI_RMT_NVS_ENABLED
    """
    if target == "esp32s3":
        enabled += " BT_CONTROLLER_ENABLED ESP_CONSOLE_USB_SERIAL_JTAG SPIRAM_MODE_OCT VFS_SUPPORT_IO"
        disabled += " BT_CTRL_MODEM_SLEEP PM_ENABLE BT_CONTROLLER_DISABLED"
        required.update(BT_CTRL_BLE_MAX_ACT="6", BT_CTRL_SLEEP_MODE_EFF="0")
    else:
        enabled += """
            BT_CONTROLLER_DISABLED ESP_HOSTED ESP_HOSTED_HOST ESP_HOSTED_HOST_FEAT_BT_READY
            ESP_HOSTED_CP_TARGET_ESP32C6 ESP_HOSTED_HOST_TRANSPORT_BUS_SDIO
            ESP_HOSTED_HOST_FEAT_WIFI_READY ESP_CONSOLE_NONE
        """
        disabled += " BT_CONTROLLER_ENABLED"
    required.update(dict.fromkeys(enabled.split(), "y"))
    required.update(dict.fromkeys(disabled.split(), "n"))
    bad = [k for k, v in required.items() if cfg.get("CONFIG_" + k, "n") != v]
    if bad:
        raise SystemExit("Unexpected resolved options: " + ", ".join(sorted(bad)))


def stage(destination, target, full):
    # The demo CMakeLists expects components two levels up. Both the source
    # example and these disposable directories sit at the required depth.
    destination.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(HERE / "CMakeLists.txt", destination / "CMakeLists.txt")
    shutil.copytree(HERE / "main", destination / "main")
    cfg = settings(target, full)
    data = "".join(f"{key}={value}\n" for key, value in cfg.items())
    (destination / "sdkconfig.defaults").write_bytes(data.encode("ascii"))


def build(target, full):
    if not os.environ.get("IDF_PATH"):
        raise SystemExit("Open an ESP-IDF 6.1.1 development shell.")
    idf = (Path(os.environ["IDF_PATH"]) / "tools" / "idf.py").resolve()
    if not idf.is_file():
        raise SystemExit("ESP-IDF entry point missing.")
    env = os.environ.copy()
    for key in ("ESPPORT", "ESPBAUD", "SDKCONFIG", "SDKCONFIG_DEFAULTS"):
        env.pop(key, None)
    env["IDF_TARGET"] = target
    version = subprocess.check_output([sys.executable, str(idf), "--version"], text=True, env=env)
    if not re.search(r"ESP-IDF v?6\.1\.1(?:\s|$)", version):
        raise SystemExit("Use the ESP-IDF 6.1.1 release.")
    profile = target + ("-8" if full else "-4")
    dest = ROOT / "out" / profile
    if dest.exists():
        raise SystemExit("Build directory already exists. Preserve it and use a fresh extraction.")
    stage(dest, target, full)
    for action in ("reconfigure", "build", "size-components"):
        subprocess.run([sys.executable, str(idf), "-DIDF_TARGET=" + target, action],
                       check=True, cwd=dest, env=env)
        resolved(dest / "sdkconfig", target, full)
    size = (dest / "build" / "bitchat_demo.bin").stat().st_size
    print(f"BUILD profile={profile} bytes={size} link_only={int(target == 'esp32p4')}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("target", choices=TARGETS)
    cli.add_argument("--full", action="store_true", help="use 8 assemblies and 8 sessions")
    args = cli.parse_args()
    build(args.target, args.full)

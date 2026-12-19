#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the actual adapter with synthetic IDF and Hosted dependencies.

No devices or network required. These scripted callbacks check adapter policy,
not Espressif ABI, radio timing, stack safety, or actual Bluetooth behavior.
Use --sanitize for ASan and UBSan on Linux. CC defaults to cc.
"""
import argparse
from ctypes.util import find_library
import os
from pathlib import Path
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
COMP = HERE.parents[1] / "components" / "simplego_bitchat"
HOSTED = (
    "eh_common_caps.h", "eh_common_fw_version.h", "eh_host_feat_rpc.h",
    "eh_host_feat_rpc_ext_v2_types.h", "eh_host_mcu_transport_init_event.h",
    "eh_host_mcu_transport_state.h", "esp_hosted_bt_host_stack.h",
)
NIMBLE = (
    "nimble/nimble_port.h", "nimble/nimble_port_freertos.h",
    "nimble/nimble_npl.h", "host/ble_hs.h", "host/util/util.h",
    "host/ble_gap.h", "host/ble_gatt.h", "host/ble_uuid.h",
    "os/os_mbuf.h", "freertos/FreeRTOS.h", "freertos/task.h",
    "services/gatt/ble_svc_gatt.h", "services/gap/ble_svc_gap.h",
    "esp_timer.h", "sodium.h",
)

CONFIG = """#pragma once
#define CONFIG_BT_ENABLED 1
#define CONFIG_BT_NIMBLE_ENABLED 1
#define CONFIG_BT_NIMBLE_MAX_CONNECTIONS 3
#define CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE 4096
#define CONFIG_BT_NIMBLE_ROLE_CENTRAL 1
#define CONFIG_BT_NIMBLE_ROLE_PERIPHERAL 1
#define CONFIG_BT_NIMBLE_ROLE_OBSERVER 1
#define CONFIG_BT_NIMBLE_ROLE_BROADCASTER 1
#define CONFIG_BT_NIMBLE_GATT_CLIENT 1
#define CONFIG_BT_NIMBLE_GATT_SERVER 1
#define CONFIG_BT_NIMBLE_MEM_ALLOC_MODE_EXTERNAL 1
#define CONFIG_BT_NIMBLE_ATT_PREFERRED_MTU 517
#define CONFIG_BT_NIMBLE_TRANSPORT_EVT_SIZE 257
#define CONFIG_BT_NIMBLE_LOG_LEVEL 4
#define CONFIG_BT_NIMBLE_LOG_LEVEL_NONE 1
#define CONFIG_BT_NIMBLE_STATIC_TO_DYNAMIC 1
#define CONFIG_SGBC_SERVICE 1
"""
P4 = """#define CONFIG_IDF_TARGET_ESP32P4 1
#define CONFIG_ESP_HOSTED_HOST_TRANSPORT_BUS_SDIO_READY 1
#define CONFIG_ESP_HOSTED_HOST_FEAT_BT_READY 1
#define CONFIG_ESP_HOSTED_HOST_FEAT_BT 1
#define CONFIG_ESP_HOSTED_HOST_FEAT_BT_MAC ""
#define CONFIG_BT_CONTROLLER_DISABLED 1
"""
S3 = """#define CONFIG_IDF_TARGET_ESP32S3 1
#define CONFIG_BT_CONTROLLER_ENABLED 1
"""


def check(path, p4, sanitize, inbound=False):
    assert not (p4 and inbound)
    for name in NIMBLE + (HOSTED if p4 else ()):
        dest = path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        header = "mock_hosted.h" if name in HOSTED else "mock_nimble.h"
        dest.write_text(f'#include "{header}"\n', encoding="ascii")
    (path / "sdkconfig.h").write_text(CONFIG + (P4 if p4 else S3) +
        ("#define CONFIG_SGBC_TEST_INBOUND_ONLY 1\n" if inbound else ""), encoding="ascii")
    (path / "esp_err.h").write_text(
        "#pragma once\ntypedef int esp_err_t;\n#define ESP_OK 0\n", encoding="ascii")
    flags = ["-std=gnu17", "-Wall", "-Wextra", "-Werror", "-Wformat=2", "-O1",
             "-I", str(path), "-I", str(HERE), "-I", str(COMP / "include"),
             "-I", str(COMP / "private"), "-DESP_PLATFORM=1"]
    if sanitize:
        flags.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                      "-fno-sanitize-recover=all", "-no-pie"])
    out = path / "test_adapter"
    sources = [str(COMP / "port" / "bc_nimble.c"), str(COMP / "src/bc_diag.c"), str(HERE / "test_adapter.c")]
    if inbound:
        sources[-1] = str(HERE / "test_inbound.c")
    if p4:
        sources.append(str(HERE / "test_hosted.c"))
    sodium = find_library("sodium")
    lib = "-l:" + sodium if sodium and sodium.startswith("libsodium.so") else "-lsodium"
    subprocess.run([os.environ.get("CC", "cc"), *flags, *sources, lib, "-o", str(out)],
                   check=True)
    subprocess.run([str(out)], check=True, timeout=15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sanitize", action="store_true")
    args = parser.parse_args()
    for hosted,inbound in ((False,True),(False,False),(True,False)):
        with tempfile.TemporaryDirectory() as tmp:
            check(Path(tmp), hosted, args.sanitize, inbound)

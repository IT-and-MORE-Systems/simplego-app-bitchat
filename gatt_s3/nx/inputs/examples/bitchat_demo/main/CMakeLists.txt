# SPDX-License-Identifier: AGPL-3.0-only
if(IDF_TARGET STREQUAL "esp32s3")
    idf_component_register(SRCS "main.c" "bc_meter.c" PRIV_REQUIRES simplego_bitchat bt heap esp_driver_usb_serial_jtag
                           esp_timer freertos mbedtls espressif__libsodium espressif__zlib)
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=nimble_port_init")
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_bt_controller_init")
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_bt_controller_enable")
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_nimble_enable")
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_nimble_disable")
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=nimble_port_deinit")
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_bt_controller_disable")
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_bt_controller_deinit")
elseif(IDF_TARGET STREQUAL "esp32p4")
    # Retain the actual host, worker and radio path without starting anything.
    idf_component_register(SRCS "p4_check.c" PRIV_REQUIRES simplego_bitchat)
    foreach(entry sgbc_start sgbc_stop sgbc_wipe sgbc_peers sgbc_stats
                  sgbc_send_public sgbc_send_private sgbc_fingerprint_self sgbc_set_pressure)
        target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,-u,${entry}")
    endforeach()
else()
    message(FATAL_ERROR "Use esp32s3 for the T-Deck Plus or esp32p4 for the isolated link check")
endif()

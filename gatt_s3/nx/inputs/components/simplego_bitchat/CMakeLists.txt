# SPDX-License-Identifier: AGPL-3.0-only
set(sgbc_sources src/bc_diag.c src/bc_wire.c src/bc_payload.c src/bc_frag.c src/bc_relay.c
     src/bc_mesh.c src/bc_primitives.c src/bc_noise.c src/bc_private.c src/bc_direct.c
     src/bc_history.c)
set(sgbc_deps mbedtls bt esp_timer heap)
if(IDF_TARGET STREQUAL "esp32p4")
    list(APPEND sgbc_deps espressif__esp_hosted)
endif()
if(CONFIG_SGBC_SERVICE)
    list(APPEND sgbc_sources service/bc_runtime.c service/bc_identity.c
        service/bc_worker.c port/bc_nimble.c)
endif()
idf_component_register(SRCS ${sgbc_sources}
    INCLUDE_DIRS "include" PRIV_INCLUDE_DIRS "private"
    PRIV_REQUIRES ${sgbc_deps})

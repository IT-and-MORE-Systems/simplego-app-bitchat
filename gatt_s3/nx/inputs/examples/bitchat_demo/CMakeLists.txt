# SPDX-License-Identifier: AGPL-3.0-only
cmake_minimum_required(VERSION 3.22)
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../components")
if(BC_RX_VENDOR)
    list(APPEND EXTRA_COMPONENT_DIRS "${BC_RX_VENDOR}/espressif__libsodium"
                                    "${BC_RX_VENDOR}/espressif__zlib")
endif()
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(bitchat_demo)
if(BC_RX_VENDOR)
    idf_component_get_property(bc_target simplego_bitchat COMPONENT_LIB)
    target_link_libraries(${bc_target} PRIVATE idf::espressif__libsodium idf::espressif__zlib)
endif()

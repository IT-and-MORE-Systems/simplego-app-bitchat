// SPDX-License-Identifier: AGPL-3.0-only
/* P4 cross-link only. Never deploy this image. The Phone owns the C6. */
#include "sdkconfig.h"
#include "simplego_bitchat.h"

#if !CONFIG_SGBC_SERVICE || !CONFIG_IDF_TARGET_ESP32P4 || !CONFIG_ESP_HOSTED_HOST_FEAT_BT_READY || \
    !CONFIG_ESP_HOSTED_HOST_TRANSPORT_BUS_SDIO || !CONFIG_BT_CONTROLLER_DISABLED
#error "P4 requires the verified external controller and Hosted SDIO profile"
#endif

void app_main(void) {}

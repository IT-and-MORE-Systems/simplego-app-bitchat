// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SGBC_SEALED_NVS_H
#define SGBC_SEALED_NVS_H
#include "sealed_identity.h"
#include <nvs.h>
/* slot must point to an exclusive nvs_handle_t opened by the profile owner.
 * This adapter never initializes NVS, formats partitions or touches the radio. */
int si_nvs_read(void *slot, uint8_t blob[SI_BLOB_LEN]);
bool si_nvs_create(void *slot, const uint8_t blob[SI_BLOB_LEN]);
bool si_nvs_erase(void *slot);
#endif

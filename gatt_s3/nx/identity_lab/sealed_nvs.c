// SPDX-License-Identifier: AGPL-3.0-only
#include "sealed_nvs.h"
static const char name[]="identity.v1";

int si_nvs_read(void *slot, uint8_t blob[SI_BLOB_LEN])
{
    if (!slot || !blob) return SGBC_INVALID;
    size_t n=SI_BLOB_LEN;
    esp_err_t rc=nvs_get_blob(*(nvs_handle_t *)slot,name,blob,&n);
    if (rc==ESP_ERR_NVS_NOT_FOUND) return SGBC_NOT_FOUND;
    return rc==ESP_OK && n==SI_BLOB_LEN ? SGBC_OK : SGBC_INVALID;
}

bool si_nvs_create(void *slot, const uint8_t blob[SI_BLOB_LEN])
{
    if (!slot || !blob) return false;
    nvs_handle_t h=*(nvs_handle_t *)slot;
    size_t n=0;
    return nvs_get_blob(h,name,NULL,&n)==ESP_ERR_NVS_NOT_FOUND &&
           nvs_set_blob(h,name,blob,SI_BLOB_LEN)==ESP_OK && nvs_commit(h)==ESP_OK;
}

bool si_nvs_erase(void *slot)
{
    if (!slot) return false;
    nvs_handle_t h=*(nvs_handle_t *)slot;
    esp_err_t rc=nvs_erase_key(h,name);
    return (rc==ESP_OK || rc==ESP_ERR_NVS_NOT_FOUND) && nvs_commit(h)==ESP_OK;
}

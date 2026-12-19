// SPDX-License-Identifier: AGPL-3.0-only
#ifndef SGBC_RADIO_H
#define SGBC_RADIO_H
#include "simplego_bitchat.h"
#include <stddef.h>

#define BC_RADIO_LINKS 3u
#define BC_RADIO_BYTES 3072u
typedef union { max_align_t align; unsigned char data[BC_RADIO_BYTES]; } bc_radio_t;
typedef struct {
    uint32_t generation; /* Nonzero for connected slots, change on every reuse. */
    uint16_t budget;     /* 0 until TX ready, else usable bytes <= 512. */
    bool central;        /* Local GATT client. */
} bc_radio_link_t;
typedef struct {
    bc_radio_link_t link[BC_RADIO_LINKS];
    uint32_t drops; /* Cumulative adapter drops, excluding failed rx offers. */
    bool ready; /* Controller and host synchronized. */
} bc_radio_view_t;

/* Called from a host task only. The receiver synchronously copies up to 512
 * bytes. False means rejected and already counted. Never wait for the worker. */
typedef bool (*bc_radio_rx_t)(void *ctx, unsigned slot, uint32_t generation,
                              const uint8_t *value, size_t len);

/* All operations below are serialized on the worker. Zeroed PSRAM context.
 * stop is required even if start failed. poll returns false on fatal error. */
bool bc_radio_start(bc_radio_t *r, sgbc_power_t power, bc_radio_rx_t rx, void *ctx);
bool bc_radio_poll(bc_radio_t *r, bc_radio_view_t *view);
typedef enum { BC_TX_OK, BC_TX_BUSY, BC_TX_DROP } bc_tx_result_t;
/* Check slot and generation before sending. Copy during the call. */
bc_tx_result_t bc_radio_send(bc_radio_t *r, unsigned slot, uint32_t generation,
                             const uint8_t *value, size_t len);
/* Application origin and train boundaries stay local to the transport. */
enum { BC_TAG_ANN = 1, BC_TAG_PUB = 2, BC_TAG_PRIVATE = 3,
       BC_TAG_MASK = 3, BC_FIRST = 4, BC_LAST = 8, BC_SPLIT = 16, BC_ACK = 32 };
bc_tx_result_t bc_radio_post(bc_radio_t *, unsigned, uint32_t, const uint8_t *, size_t, unsigned);
/* False on incomplete teardown. Will be retried while retaining context. */
bool bc_radio_stop(bc_radio_t *r);
#endif

// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_frag.h"
#include "bc_crypto.h"

#include <string.h>

enum { FRAGMENT = 0x20, REQUEST_SYNC = 0x21 };

_Static_assert(BC_FRAG_SLOT_COUNT > 0 && BC_FRAG_SLOT_COUNT <= 8, "invalid slot count");
_Static_assert(BC_FRAG_PER_SENDER > 0, "invalid sender quota");
_Static_assert(BC_FRAG_FRAME_MAX <= UINT16_MAX, "offset size");
_Static_assert(sizeof(bc_frag_pool_t) + BC_FRAG_FRAME_MAX <= 160u * 1024u,
               "fragment pool and one completion buffer exceed the budget");

/* Equality of a public ID or payload does not authenticate the sender. */
static bool equal_bytes(const uint8_t *a, const uint8_t *b, size_t n)
{
    return sodium_memcmp(a, b, n) == 0;
}

bool bc_frag_parse(const uint8_t *payload, size_t len, bc_frag_view_t *view)
{
    if (!view) {
        return false;
    }
    *view = (bc_frag_view_t){0};
    if (!payload || len <= BC_FRAG_HEADER || len > BC_FRAG_PAYLOAD_MAX) {
        return false;
    }
    const uint16_t index = (uint16_t)(((uint16_t)payload[8] << 8) | payload[9]);
    const uint16_t total = (uint16_t)(((uint16_t)payload[10] << 8) | payload[11]);
    if (!total || total > BC_FRAG_MAX_COUNT || index >= total || payload[12] == FRAGMENT) {
        return false;
    }
    memcpy(view->id, payload, 8);
    view->index = index;
    view->total = total;
    view->original_type = payload[12];
    view->data = payload + BC_FRAG_HEADER;
    view->len = len - BC_FRAG_HEADER;
    return true;
}

size_t bc_frag_count(size_t frame_len, size_t chunk_size)
{
    if (!frame_len || frame_len > BC_FRAG_FRAME_MAX ||
        !chunk_size || chunk_size > BC_FRAG_CHUNK_MAX) {
        return 0;
    }
    const size_t count = 1u + (frame_len - 1u) / chunk_size;
    return count <= BC_FRAG_MAX_COUNT ? count : 0;
}

size_t bc_frag_encode(uint8_t *out, size_t cap, const uint8_t id[8],
                      uint8_t original_type, const uint8_t *frame,
                      size_t frame_len, size_t chunk_size, size_t index)
{
    const size_t count = bc_frag_count(frame_len, chunk_size);
    if (!out || !id || !frame || original_type == FRAGMENT || index >= count) {
        return 0;
    }
    const size_t offset = index * chunk_size;
    const size_t left = frame_len - offset;
    const size_t n = left < chunk_size ? left : chunk_size;
    if (cap < BC_FRAG_HEADER + n) {
        return 0;
    }
    uint8_t saved_id[8];
    memcpy(saved_id, id, sizeof(saved_id));
    memmove(out + BC_FRAG_HEADER, frame + offset, n);
    memcpy(out, saved_id, sizeof(saved_id));
    out[8] = (uint8_t)(index >> 8);
    out[9] = (uint8_t)index;
    out[10] = (uint8_t)(count >> 8);
    out[11] = (uint8_t)count;
    out[12] = original_type;
    return BC_FRAG_HEADER + n;
}

size_t bc_frag_expire(bc_frag_pool_t *pool, uint64_t now_ms)
{
    if (!pool) {
        return 0;
    }
    size_t expired = 0;
    for (size_t i = 0; i < BC_FRAG_SLOT_COUNT; ++i) {
        bc_frag_slot_t *slot = &pool->slots[i];
        if (slot->total && now_ms - slot->started_ms >= BC_FRAG_TIMEOUT_MS) {
            sodium_memzero(slot, sizeof(*slot));
            ++expired;
        }
    }
    pool->expired += expired;
    return expired;
}

void bc_frag_clear(bc_frag_pool_t *pool)
{
    if (pool) {
        sodium_memzero(pool, sizeof(*pool));
    }
}

/* The first accepted bytes at each index stay immutable. Copy to the output
 * in index order only once. There is no assumption of uniform chunk lengths. */
static bc_frag_result_t append(bc_frag_slot_t *slot, const bc_frag_view_t *v,
                               uint8_t *out, size_t cap, size_t *written)
{
    const uint16_t i = v->index;
    if (slot->length[i]) {
        if (slot->length[i] != v->len ||
            !equal_bytes(slot->bytes + slot->offset[i], v->data, v->len)) {
            return BC_FRAG_CONFLICT;
        }
        return BC_FRAG_DUPLICATE;
    }
    const size_t next = slot->used + v->len;
    const size_t missing = slot->total - slot->received - 1u;
    if (next + missing > BC_FRAG_FRAME_MAX) {
        return BC_FRAG_TOO_LARGE; /* Every missing chunk needs at least one byte. */
    }
    if (missing == 0 && cap < next) {
        return BC_FRAG_OUTPUT;
    }
    slot->offset[i] = slot->used;
    slot->length[i] = (uint16_t)v->len;
    memcpy(slot->bytes + slot->used, v->data, v->len);
    slot->used = (uint16_t)next;
    ++slot->received;
    if (missing) {
        return BC_FRAG_STORED;
    }
    /* A nonempty chunk occupies exactly one distinct index. Their union is
     * now the complete range, with aggregate size next <= cap. */
    size_t pos = 0;
    for (uint16_t j = 0; j < slot->total; ++j) {
        memcpy(out + pos, slot->bytes + slot->offset[j], slot->length[j]);
        pos += slot->length[j];
    }
    sodium_memzero(slot, sizeof(*slot));
    *written = pos;
    return BC_FRAG_COMPLETE;
}

bc_frag_result_t bc_frag_push(bc_frag_pool_t *pool, const bc_frag_meta_t *meta,
                              const uint8_t *payload, size_t len, uint64_t now_ms,
                              uint8_t *out, size_t cap, size_t *written)
{
    if (!written) {
        return BC_FRAG_INVALID;
    }
    *written = 0;
    bc_frag_view_t v;
    if (!pool || !meta || !out || !bc_frag_parse(payload, len, &v)) {
        return BC_FRAG_INVALID;
    }
    /* A sync response must be attributable to one bound link. A request
     * cannot also be a reply. Neither may become a multi-hop train. */
    if ((meta->rsr || v.original_type == REQUEST_SYNC) &&
        (meta->ttl || !meta->scope || (meta->rsr && v.original_type == REQUEST_SYNC))) {
        return BC_FRAG_INVALID;
    }
    bc_frag_expire(pool, now_ms);
    uint8_t recipient[8];
    if (meta->recipient) {
        memcpy(recipient, meta->recipient, 8);
    } else {
        memset(recipient, 0xff, 8);
    }
    bc_frag_slot_t *available = NULL;
    size_t by_sender = 0;
    for (size_t i = 0; i < BC_FRAG_SLOT_COUNT; ++i) {
        bc_frag_slot_t *slot = &pool->slots[i];
        if (!slot->total) {
            if (!available) {
                available = slot;
            }
            continue;
        }
        if (!equal_bytes(slot->sender, meta->sender, 8)) {
            continue;
        }
        ++by_sender;
        if (slot->scope != meta->scope || !equal_bytes(slot->id, v.id, 8)) {
            continue;
        }
        if (slot->total != v.total || slot->original_type != v.original_type ||
            slot->timestamp != meta->timestamp || slot->rsr != meta->rsr ||
            !equal_bytes(slot->recipient, recipient, 8)) {
            return BC_FRAG_CONFLICT;
        }
        return append(slot, &v, out, cap, written);
    }
    if (v.total == 1) {
        if (cap < v.len) {
            return BC_FRAG_OUTPUT;
        }
        memmove(out, v.data, v.len);
        *written = v.len;
        return BC_FRAG_COMPLETE;
    }
    if (!available || by_sender >= BC_FRAG_PER_SENDER) {
        return BC_FRAG_FULL;
    }
    available->started_ms = now_ms;
    available->scope = meta->scope;
    available->timestamp = meta->timestamp;
    memcpy(available->sender, meta->sender, 8);
    memcpy(available->recipient, recipient, 8);
    memcpy(available->id, v.id, 8);
    available->total = v.total;
    available->original_type = v.original_type;
    available->rsr = meta->rsr;
    return append(available, &v, out, cap, written);
}

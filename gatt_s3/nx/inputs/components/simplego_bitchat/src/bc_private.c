// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_private.h"

#include <string.h>

/* The private text and peer-state TLV namespaces are distinct. */
enum {
    ID_TAG = 0, TEXT_TAG = 1,
    STATE_VERSION = 1, CAPABILITIES_TAG = 1, SIGNING_KEY_TAG = 2
};

static bool valid_utf8(bc_text_t field, size_t max_len)
{
    bc_text_t checked;
    return field.len <= max_len && bc_public_decode(field.data, field.len, &checked);
}

/* Both Apple and Android require canonical, minimally sized little-endian
 * capability bits here, unlike the more permissive discovery field. */
static size_t capability_size(uint64_t bits)
{
    size_t n = 1;
    while ((bits >>= 8) != 0) ++n;
    return n;
}

/* Return the canonical encoded size, or zero for an unsupported or malformed
 * value. All sums use bounded field lengths. No bytes have been written yet. */
static size_t encoded_size(const bc_private_t *v)
{
    if (v->type == BC_PRIVATE_PEER_STATE) {
        if (v->message_id.len || v->text.len || !v->signing_public_key.data ||
            v->signing_public_key.len != BC_PAYLOAD_KEY_BYTES) return 0;
        return 6u + capability_size(v->capabilities) + BC_PAYLOAD_KEY_BYTES;
    }
    if (v->type != BC_PRIVATE_MESSAGE && v->type != BC_PRIVATE_DELIVERED &&
        v->type != BC_PRIVATE_READ) return 0;
    if (v->signing_public_key.len || v->capabilities ||
        !valid_utf8(v->message_id, BC_PRIVATE_ID_MAX)) return 0;
    if (v->type == BC_PRIVATE_MESSAGE) {
        if (!valid_utf8(v->text, BC_PRIVATE_TEXT_MAX)) return 0;
        return 5u + v->message_id.len + v->text.len;
    }
    return v->text.len ? 0 : 1u + v->message_id.len;
}

/* Check both possible orders of disjoint and overlapping spans without
 * adding untrusted lengths to pointer values. */
static bool overlaps(const uint8_t *out, size_t out_len, bc_payload_view_t field)
{
    if (!field.len) return false;
    uintptr_t a = (uintptr_t)out, b = (uintptr_t)field.data;
    return a <= b ? b - a < out_len : a - b < field.len;
}

bool bc_private_encode(const bc_private_t *value, uint8_t *out, size_t cap,
                       size_t *written)
{
    if (!written) return false;
    *written = 0;
    if (!value || !out) return false;
    size_t n = encoded_size(value);
    if (!n || n > cap || overlaps(out, n, value->message_id) ||
        overlaps(out, n, value->text) || overlaps(out, n, value->signing_public_key)) {
        return false;
    }
    out[0] = value->type;
    if (value->type == BC_PRIVATE_PEER_STATE) {
        size_t bytes = capability_size(value->capabilities);
        out[1] = STATE_VERSION;
        out[2] = CAPABILITIES_TAG;
        out[3] = (uint8_t)bytes;
        for (size_t i = 0; i < bytes; ++i) {
            out[4 + i] = (uint8_t)(value->capabilities >> (8u * i));
        }
        out[4 + bytes] = SIGNING_KEY_TAG;
        out[5 + bytes] = BC_PAYLOAD_KEY_BYTES;
        memcpy(out + 6 + bytes, value->signing_public_key.data, BC_PAYLOAD_KEY_BYTES);
    } else if (value->type == BC_PRIVATE_MESSAGE) {
        size_t id_len = value->message_id.len;
        out[1] = ID_TAG;
        out[2] = (uint8_t)id_len;
        memcpy(out + 3, value->message_id.data, id_len);
        out[3 + id_len] = TEXT_TAG;
        out[4 + id_len] = (uint8_t)value->text.len;
        memcpy(out + 5 + id_len, value->text.data, value->text.len);
    } else {
        /* A receipt has no TLV, length prefix, nickname or extra peer ID. */
        memcpy(out + 1, value->message_id.data, value->message_id.len);
    }
    *written = n;
    return true;
}

static bool parse_fields(bc_private_t *v, const uint8_t *data, size_t len)
{
    bool state = v->type == BC_PRIVATE_PEER_STATE;
    bool got_caps = false;
    size_t off = 1;
    if (state) {
        if (len < 2 || data[off++] != STATE_VERSION) return false;
    }
    while (off < len) {
        if (len - off < 2) return false;
        uint8_t tag = data[off++];
        size_t size = data[off++];
        if (len - off < size) return false;
        bc_payload_view_t field = {data + off, size};
        off += size;
        if (!state) {
            if (tag == ID_TAG && !v->message_id.data) {
                v->message_id = field;
            } else if (tag == TEXT_TAG && !v->text.data) {
                v->text = field;
            } else {
                return false;
            }
        } else if (tag == CAPABILITIES_TAG) {
            if (got_caps || !size || size > 8 || (size > 1 && field.data[size - 1] == 0)) {
                return false;
            }
            got_caps = true;
            for (size_t i = 0; i < size; ++i) {
                v->capabilities |= (uint64_t)field.data[i] << (8u * i);
            }
        } else if (tag == SIGNING_KEY_TAG) {
            if (v->signing_public_key.data || size != BC_PAYLOAD_KEY_BYTES) return false;
            v->signing_public_key = field;
        }
        /* Well-formed unknown peer-state extensions are skipped. */
    }
    return !state || got_caps;
}

bool bc_private_decode(const uint8_t *data, size_t len, bc_private_t *view)
{
    if (!view) return false;
    *view = (bc_private_t){0};
    if (!data || len < 2 || len > BC_PRIVATE_MAX) return false;
    bc_private_t v = {.type = data[0]};
    switch (v.type) {
    case BC_PRIVATE_PEER_STATE:
    case BC_PRIVATE_MESSAGE:
        if (!parse_fields(&v, data, len)) return false;
        break;
    case BC_PRIVATE_READ:
    case BC_PRIVATE_DELIVERED:
        v.message_id = (bc_text_t){data + 1, len - 1};
        break;
    default:
        return false;
    }
    if (!encoded_size(&v)) return false;
    *view = v;
    return true;
}

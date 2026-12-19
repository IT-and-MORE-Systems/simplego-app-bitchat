// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_payload.h"

#include <string.h>

/* Bitchat ANNOUNCE TLVs. See docs/PAYLOAD.md for pinned source versions. */
enum {
    TAG_NICKNAME = 1,
    TAG_NOISE_KEY = 2,
    TAG_SIGNING_KEY = 3,
    TAG_NEIGHBORS = 4,
    TAG_CAPABILITIES = 5
};

/* Accept only shortest-form UTF-8 scalar values. Exclude NUL so consumers
 * cannot silently truncate a displayed name or message at a C boundary. */
static bool valid_text(bc_text_t text, size_t limit)
{
    if (!text.data || !text.len || text.len > limit) {
        return false;
    }
    size_t i = 0;
    while (i < text.len) {
        uint8_t lead = text.data[i++];
        if (lead == 0) {
            return false;
        }
        if (lead < 0x80) {
            continue;
        }
        if (lead < 0xc2 || lead > 0xf4) {
            return false;
        }
        size_t extra = lead < 0xe0 ? 1u : lead < 0xf0 ? 2u : 3u;
        if (text.len - i < extra) {
            return false;
        }
        uint8_t second = text.data[i];
        if ((lead == 0xe0 && second < 0xa0) || (lead == 0xed && second > 0x9f) ||
            (lead == 0xf0 && second < 0x90) || (lead == 0xf4 && second > 0x8f)) {
            return false;
        }
        for (size_t j = 0; j < extra; ++j) {
            if ((text.data[i++] & 0xc0) != 0x80) {
                return false;
            }
        }
    }
    return true;
}

bool bc_public_decode(const uint8_t *payload, size_t len, bc_text_t *view)
{
    if (!view) {
        return false;
    }
    bc_text_t text = {payload, len};
    bool ok = valid_text(text, BC_PAYLOAD_PUBLIC_MAX);
    *view = ok ? text : (bc_text_t){0};
    return ok;
}

bool bc_public_encode(const bc_text_t *value, uint8_t *out, size_t cap,
                      size_t *written)
{
    if (!written) {
        return false;
    }
    *written = 0;
    if (!value || !out || value->len > cap || !valid_text(*value, BC_PAYLOAD_PUBLIC_MAX)) {
        return false;
    }
    memmove(out, value->data, value->len);
    *written = value->len;
    return true;
}

static bool valid_announce(const bc_announce_t *a)
{
    return valid_text(a->nickname, BC_PAYLOAD_NICKNAME_MAX) &&
           a->noise_public_key.data && a->noise_public_key.len == BC_PAYLOAD_KEY_BYTES &&
           a->signing_public_key.data && a->signing_public_key.len == BC_PAYLOAD_KEY_BYTES &&
           (!a->neighbors.len || a->neighbors.data) &&
           a->neighbors.len <= BC_PAYLOAD_NEIGHBORS_MAX * BC_PAYLOAD_PEER_BYTES &&
           a->neighbors.len % BC_PAYLOAD_PEER_BYTES == 0 &&
           (a->has_capabilities || !a->capabilities);
}

bool bc_announce_decode(const uint8_t *payload, size_t len, bc_announce_t *view)
{
    if (!view) {
        return false;
    }
    *view = (bc_announce_t){0};
    if (!payload || len > BC_PAYLOAD_ANNOUNCE_MAX) {
        return false;
    }

    bc_announce_t a = {0};
    size_t pos = 0;
    unsigned seen = 0;
    while (pos < len) {
        if (len - pos < 2) {
            return false;
        }
        uint8_t tag = payload[pos++];
        uint8_t n = payload[pos++];
        if (len - pos < n) {
            return false;
        }
        bc_payload_view_t field = {payload + pos, n};
        pos += n;
        if (tag < TAG_NICKNAME || tag > TAG_CAPABILITIES) {
            continue;
        }
        unsigned bit = 1u << tag;
        if (seen & bit) {
            return false;
        }
        seen |= bit;
        switch (tag) {
        case TAG_NICKNAME:
            a.nickname = field;
            break;
        case TAG_NOISE_KEY:
            a.noise_public_key = field;
            break;
        case TAG_SIGNING_KEY:
            a.signing_public_key = field;
            break;
        case TAG_NEIGHBORS:
            if (n) {
                a.neighbors = field;
            }
            break;
        case TAG_CAPABILITIES:
            a.has_capabilities = true;
            /* The apps treat an empty field as present zero and ignore
             * future capability bits beyond the low 64. */
            for (size_t i = 0; i < n && i < sizeof(a.capabilities); ++i) {
                a.capabilities |= (uint64_t)field.data[i] << (8 * i);
            }
            break;
        }
    }
    if (!valid_announce(&a)) {
        return false;
    }
    *view = a;
    return true;
}

/* Compare distances on flat ESP and host address spaces. Avoid adding
 * lengths to addresses or ordering unrelated C pointers. */
static bool overlaps(const uint8_t *out, size_t size, bc_payload_view_t field)
{
    if (!field.len) {
        return false;
    }
    uintptr_t a = (uintptr_t)out, b = (uintptr_t)field.data;
    return a <= b ? b - a < size : a - b < field.len;
}

static size_t put_field(uint8_t *out, uint8_t tag, bc_payload_view_t field)
{
    out[0] = tag;
    out[1] = (uint8_t)field.len;
    memcpy(out + 2, field.data, field.len);
    return 2 + field.len;
}

bool bc_announce_encode(const bc_announce_t *value, uint8_t *out, size_t cap,
                        size_t *written)
{
    if (!written) {
        return false;
    }
    *written = 0;
    if (!value || !out || !valid_announce(value)) {
        return false;
    }
    size_t width = 0;
    if (value->has_capabilities) {
        uint64_t bits = value->capabilities;
        do {
            ++width;
            bits >>= 8;
        } while (bits);
    }
    /* Each span has already passed its own limit. At most 417 bytes. */
    size_t need = 6 + value->nickname.len + 2 * BC_PAYLOAD_KEY_BYTES;
    if (value->neighbors.len) {
        need += 2 + value->neighbors.len;
    }
    if (width) {
        need += 2 + width;
    }
    if (need > cap || overlaps(out, need, value->nickname) ||
        overlaps(out, need, value->noise_public_key) ||
        overlaps(out, need, value->signing_public_key) ||
        overlaps(out, need, value->neighbors)) {
        return false;
    }

    size_t pos = put_field(out, TAG_NICKNAME, value->nickname);
    pos += put_field(out + pos, TAG_NOISE_KEY, value->noise_public_key);
    pos += put_field(out + pos, TAG_SIGNING_KEY, value->signing_public_key);
    if (value->neighbors.len) {
        pos += put_field(out + pos, TAG_NEIGHBORS, value->neighbors);
    }
    if (width) {
        out[pos++] = TAG_CAPABILITIES;
        out[pos++] = (uint8_t)width;
        for (size_t i = 0; i < width; ++i) {
            out[pos++] = (uint8_t)(value->capabilities >> (8 * i));
        }
    }
    *written = pos;
    return true;
}

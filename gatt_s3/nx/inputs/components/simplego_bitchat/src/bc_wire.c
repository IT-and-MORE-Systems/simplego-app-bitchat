// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_wire.h"
#include "bc_crypto.h"
#include <string.h>
#include <zlib.h>
#ifdef ESP_PLATFORM
#include <psa/crypto.h>
#endif

enum { RECIPIENT = 1, SIGNED = 2, COMPRESSED = 4, ROUTED = 8, RSR = 16 };

static uint64_t read_be(const uint8_t *p, size_t n)
{
    uint64_t x = 0;
    for (size_t i = 0; i < n; ++i) x = (x << 8) | p[i];
    return x;
}

static void write_be(uint8_t *p, size_t n, uint64_t x)
{
    while (n) {
        p[--n] = (uint8_t)x;
        x >>= 8;
    }
}

static size_t width(uint8_t v)
{
    return v == 1 ? 2 : v == 2 ? 4 : 0;
}

static size_t limit(uint8_t type)
{
    switch (type) {
    case BC_FRAGMENT: return 1280;
    case BC_SYNC: return 8192;
    case BC_ANNOUNCE: case 3: case 0x10: case 0x23: case 0x24:
    case 0x26: case 0x27: case 0x29: return 4096;
    case BC_PUBLIC: case 4: case 0x11: case 0x22: case 0x25: return BC_FRAME_MAX;
    default: return 0;
    }
}

static size_t ratio(uint8_t type)
{
    return type == 0x11 || type == 0x22 ? 32u : 1032u;
}

/* Validate before any addition involving untrusted lengths. */
static bool lengths(const bc_packet_t *p, size_t *logical)
{
    size_t max = limit(p->type), w = width(p->version);
    if (!max || !w || !p->sender || (p->wire_len && !p->wire_payload) ||
        p->wire_len > BC_FRAME_MAX || !!p->route != !!p->route_count ||
        (p->version == 1 && p->route_count)) return false;
    *logical = p->wire_len;
    if (!p->compressed) return *logical <= max;
    if (p->wire_len <= w || p->wire_len - w > max) return false;
    *logical = (size_t)read_be(p->wire_payload, w);
    return *logical && *logical <= max && *logical <= (p->wire_len - w) * ratio(p->type);
}

size_t bc_padding_target(size_t n, bool signing)
{
    if (!n || n > 2048) return n;
    if (!signing) return ((n + 255) / 256) * 256;
    for (size_t size = 256; size <= 2048; size *= 2)
        if (n + 16 <= size) return size;
    return n;
}

static size_t padded_size(size_t n, bool signing)
{
    size_t target = bc_padding_target(n, signing);
    return target - n <= 255 ? target : n;
}

/* No heap fallback. A stream owns the arena until its single finish call. */
static voidpf reserve(voidpf opaque, uInt count, uInt size)
{
    bc_wire_work_t *w = opaque;
    const size_t a = _Alignof(max_align_t);
    size_t pos = ((w->used + a - 1) / a) * a;
    if (!size || !count || pos > BC_WORK_ARENA || count > (BC_WORK_ARENA - pos) / size)
        return NULL;
    size_t bytes = (size_t)count * size;
    w->used = pos + bytes;
    if (w->peak < w->used) w->peak = w->used;
    return memset(w->scratch.arena + pos, 0, bytes);
}

static void release(voidpf opaque, voidpf address)
{
    (void)opaque;
    (void)address;
}

static bool transform(bc_wire_work_t *work, bool encode, const uint8_t *src, size_t len,
                      uint8_t *dst, size_t cap, size_t *produced)
{
    work->used = 0;
    z_stream s = {0};
    s.opaque = work;
    s.zalloc = reserve;
    s.zfree = release;
    s.next_in = (Bytef *)src;
    s.avail_in = (uInt)len;
    s.next_out = dst;
    s.avail_out = (uInt)cap;
    int rc = encode ? deflateInit2(&s, 6, Z_DEFLATED, -12, 5, Z_DEFAULT_STRATEGY)
                    : inflateInit2(&s, -15);
    bool ok = false;
    if (rc == Z_OK) {
        rc = encode ? deflate(&s, Z_FINISH) : inflate(&s, Z_FINISH);
        ok = rc == Z_STREAM_END && !s.avail_in && s.total_out && s.total_out <= cap;
        *produced = (size_t)s.total_out;
        int end = encode ? deflateEnd(&s) : inflateEnd(&s);
        ok = ok && end == Z_OK;
    }
    sodium_memzero(work->scratch.arena, work->used);
    sodium_memzero(&s, sizeof s);
    work->used = 0;
    return ok;
}

bool bc_decode(bc_wire_work_t *work, const uint8_t *raw, size_t len, bc_decoded_t *out)
{
    if (!out) return false;
    *out = (bc_decoded_t){0};
    if (!work || !raw || len < 22 || len > BC_FRAME_MAX) return false;
    const size_t w = width(raw[0]);
    const uint8_t f = raw[11];
    if (!w || (f & 0xe0) || (w == 2 && (f & ROUTED)) || len < 20 + w) return false;
    bc_packet_t p = {
        .version = raw[0], .type = raw[1], .ttl = raw[2], .timestamp = read_be(raw + 3, 8),
        .compressed = !!(f & COMPRESSED), .rsr = !!(f & RSR),
        .wire_len = (size_t)read_be(raw + 12, w), .sender = raw + 12 + w
    };
    size_t off = 20 + w;
    if (f & RECIPIENT) {
        if (len - off < 8) return false;
        p.recipient = raw + off;
        off += 8;
    }
    if (f & ROUTED) {
        if (off == len) return false;
        p.route_count = raw[off++];
        size_t bytes = (size_t)p.route_count * 8;
        if (!bytes || bytes > len - off) return false;
        p.route = raw + off;
        off += bytes;
    }
    if (p.wire_len > len - off) return false;
    p.wire_payload = raw + off;
    off += p.wire_len;
    if (f & SIGNED) {
        if (len - off < 64) return false;
        p.signature = raw + off;
        off += 64;
    }
    const size_t pad = len - off;
    if (pad > 255) return false;
    for (size_t i = off; i < len; ++i) if (raw[i] != pad) return false;
    size_t logical;
    if (!lengths(&p, &logical)) return false;
    const uint8_t *data = p.wire_payload;
    if (p.compressed) {
        size_t n = 0;
        if (!transform(work, false, data + w, p.wire_len - w, work->expanded, logical, &n)
            || n != logical) {
            sodium_memzero(work->expanded, logical);
            return false;
        }
        data = work->expanded;
    }
    *out = (bc_decoded_t){ .packet = p, .data = data, .len = logical, .padding = pad };
    return true;
}

bool bc_prepare(bc_wire_work_t *work, bc_packet_t *p, const uint8_t *data, size_t len,
                bool try_compression)
{
    if (!work || !p || (len && !data) || !width(p->version) || !limit(p->type) ||
        p->signature || len > limit(p->type)) return false;
    p->compressed = false;
    p->wire_payload = data;
    p->wire_len = len;
    if (!try_compression || len < 100) return true;
    const size_t w = width(p->version);
    size_t n = 0;
    if (transform(work, true, data, len, work->expanded + w, len - w, &n) &&
        n + w < len && len <= n * ratio(p->type)) {
        write_be(work->expanded, w, len);
        p->compressed = true;
        p->wire_payload = work->expanded;
        p->wire_len = n + w;
    }
    return true;
}

static bool encode(const bc_packet_t *p, bool padded, bool signing,
                   uint8_t *out, size_t cap, size_t *written)
{
    if (!written) return false;
    *written = 0;
    size_t logical;
    if (!p || !out || !lengths(p, &logical)) return false;
    size_t w = width(p->version);
    size_t n = 20 + w + (p->recipient ? 8u : 0u) +
               (p->route ? 1u + 8u * p->route_count : 0u) + p->wire_len +
               (p->signature ? 64u : 0u);
    size_t total = padded ? padded_size(n, signing) : n;
    if (total > BC_FRAME_MAX || total > cap) return false;
    out[0] = p->version;
    out[1] = p->type;
    out[2] = p->ttl;
    write_be(out + 3, 8, p->timestamp);
    out[11] = (uint8_t)((p->recipient ? RECIPIENT : 0) | (p->signature ? SIGNED : 0) |
                        (p->compressed ? COMPRESSED : 0) | (p->route ? ROUTED : 0) |
                        (p->rsr ? RSR : 0));
    write_be(out + 12, w, p->wire_len);
    size_t off = 12 + w;
    memcpy(out + off, p->sender, 8);
    off += 8;
    if (p->recipient) {
        memcpy(out + off, p->recipient, 8);
        off += 8;
    }
    if (p->route) {
        out[off++] = p->route_count;
        memcpy(out + off, p->route, 8u * p->route_count);
        off += 8u * p->route_count;
    }
    if (p->wire_len) memcpy(out + off, p->wire_payload, p->wire_len);
    if (p->signature) memcpy(out + off + p->wire_len, p->signature, 64);
    if (total > n) memset(out + n, (int)(total - n), total - n);
    *written = total;
    return true;
}

bool bc_encode(const bc_packet_t *p, bool padded, uint8_t *out, size_t cap, size_t *written)
{
    return encode(p, padded, false, out, cap, written);
}

static bool unsigned_bytes(const bc_packet_t *p, bool signing, uint8_t *out,
                           size_t cap, size_t *written)
{
    if (!p) {
        if (written) *written = 0;
        return false;
    }
    bc_packet_t q = *p;
    q.signature = NULL;
    q.ttl = 0;
    q.rsr = false;
    return encode(&q, true, signing, out, cap, written);
}

bool bc_preimage(const bc_packet_t *p, uint8_t *out, size_t cap, size_t *written)
{
    return unsigned_bytes(p, true, out, cap, written);
}

bool bc_verify(bc_wire_work_t *work, const bc_packet_t *p, const uint8_t pk[32])
{
    if (!work || !p || !p->signature || !pk) return false;
    uint8_t *msg = work->scratch.arena;
    size_t n;
    if (!bc_preimage(p, msg, BC_FRAME_MAX, &n)) return false;
    bool ok = crypto_sign_verify_detached(p->signature, msg, n, pk) == 0;
    if (!ok) {
        /* iOS 2.0 and 2.1 used wire padding for signatures. */
        size_t alt = 0;
        if (unsigned_bytes(p, false, msg, BC_FRAME_MAX, &alt) && n != alt)
            ok = crypto_sign_verify_detached(p->signature, msg, alt, pk) == 0;
        if (alt > n) n = alt;
    }
    sodium_memzero(msg, n);
    return ok;
}

bool bc_sign(bc_wire_work_t *work, const bc_packet_t *p, const uint8_t sk[64], uint8_t sig[64])
{
    if (!sig) return false;
    sodium_memzero(sig, 64);
    if (!work || !p || !sk || p->signature) return false;
    size_t n;
    uint8_t *msg = work->scratch.arena;
    if (!bc_preimage(p, msg, BC_FRAME_MAX, &n)) return false;
    unsigned long long bytes = 0;
    bool ok = crypto_sign_detached(sig, &bytes, msg, n, sk) == 0 && bytes == 64;
    sodium_memzero(msg, n);
    if (!ok) sodium_memzero(sig, 64);
    return ok;
}

static bool sha256(const uint8_t *data, size_t len, uint8_t hash[32])
{
#ifdef ESP_PLATFORM
    size_t n = 0;
    return psa_hash_compute(PSA_ALG_SHA_256, data, len, hash, 32, &n) == PSA_SUCCESS && n == 32;
#else
    return crypto_hash_sha256(hash, data, len) == 0;
#endif
}

bool bc_peer_id(const uint8_t noise_key[32], uint8_t id[8])
{
    if (!noise_key || !id) return false;
    uint8_t hash[32];
    bool ok = sha256(noise_key, 32, hash);
    if (ok) memcpy(id, hash, 8);
    else sodium_memzero(id, 8);
    sodium_memzero(hash, sizeof hash);
    return ok;
}

bool bc_digest(bc_wire_work_t *work, const bc_decoded_t *d, uint8_t digest[32])
{
    if (!work || !d || !digest || !d->packet.sender || d->len > BC_FRAME_MAX ||
        (d->len && !d->data)) return false;
    uint8_t *msg = work->scratch.arena;
    memcpy(msg, d->packet.sender, 8);
    write_be(msg + 8, 8, d->packet.timestamp);
    msg[16] = d->packet.type;
    if (d->len) memcpy(msg + 17, d->data, d->len);
    bool ok = sha256(msg, d->len + 17, digest);
    sodium_memzero(msg, d->len + 17);
    if (!ok) sodium_memzero(digest, 32);
    return ok;
}

void bc_wire_clear(bc_wire_work_t *work)
{
    if (work) sodium_memzero(work, sizeof *work);
}

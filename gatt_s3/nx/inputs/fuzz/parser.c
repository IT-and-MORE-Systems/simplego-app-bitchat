// SPDX-License-Identifier: AGPL-3.0-only
/* Host only. Parser rejection is normal. Fail the test only when the codec
 * contradicts its own contract. Diagnostics never contain input bytes. */
#include "bc_frag.h"
#include "bc_payload.h"
#include "bc_wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "parser invariant failed line=%d\n", __LINE__); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

/* Try the payload parsers independently, including on inputs without a valid
 * outer frame. This lets a short mutation reach the TLV and UTF-8 parsers. */
static void check_payload(const uint8_t *data, size_t size, uint8_t *out)
{
    bc_text_t text;
    bc_announce_t announcement, repeated;
    bc_frag_view_t fragment;
    size_t n = 0, m = 0;
    if (bc_public_decode(data, size, &text)) {
        REQUIRE(bc_public_encode(&text, out, BC_FRAME_MAX, &n));
        REQUIRE(n == size && n && !memcmp(data, out, n));
    }
    if (bc_announce_decode(data, size, &announcement)) {
        /* Unknown extensions can disappear on the first encoding. */
        uint8_t again[BC_PAYLOAD_ANNOUNCE_MAX];
        REQUIRE(bc_announce_encode(&announcement, out, BC_FRAME_MAX, &n));
        REQUIRE(bc_announce_decode(out, n, &repeated));
        REQUIRE(bc_announce_encode(&repeated, again, sizeof again, &m));
        REQUIRE(n == m && n <= sizeof again && !memcmp(out, again, n));
    }
    if (bc_frag_parse(data, size, &fragment)) {
        REQUIRE(size > BC_FRAG_HEADER && size <= BC_FRAG_PAYLOAD_MAX);
        REQUIRE(fragment.index < fragment.total && fragment.total <= BC_FRAG_MAX_COUNT);
        REQUIRE(fragment.original_type != BC_FRAGMENT && fragment.original_type == data[12]);
        REQUIRE(fragment.data == data + BC_FRAG_HEADER && fragment.len == size - BC_FRAG_HEADER);
        REQUIRE(!memcmp(fragment.id, data, sizeof fragment.id));
    }
}

/* The smoke runner counts accepted frames using this same entry point.
 * Acceptance indicates valid wire syntax only, never authentication. */
bool bc_fuzz_case(bc_wire_work_t *work, const uint8_t *data, size_t size)
{
    uint8_t encoded[BC_FRAME_MAX], saved[BC_FRAME_MAX];
    bc_decoded_t d, repeated;
    size_t n = 0, m = 0;
    if (size <= BC_FRAME_MAX) check_payload(data, size, encoded);
    if (!bc_decode(work, data, size, &d)) {
        REQUIRE(!d.data && !d.packet.sender && !d.len && !d.padding);
        return false;
    }
    REQUIRE(size <= BC_FRAME_MAX && d.padding <= size && d.padding <= 255);
    REQUIRE(d.data && d.len <= sizeof saved);
    check_payload(d.data, d.len, encoded);
    memcpy(saved, d.data, d.len);
    REQUIRE(bc_encode(&d.packet, false, encoded, sizeof encoded, &n));
    REQUIRE(n == size - d.padding && !memcmp(data, encoded, n));

    /* Canonical padding may differ from the input. Verify the complete
     * padded frame stabilizes and preserves the original logical data. */
    REQUIRE(bc_encode(&d.packet, true, encoded, sizeof encoded, &m));
    REQUIRE(n <= m && m <= sizeof encoded && !memcmp(data, encoded, n));
    REQUIRE(bc_decode(work, encoded, m, &repeated));
    REQUIRE(repeated.padding == m - n && repeated.len == d.len);
    REQUIRE(!memcmp(repeated.data, saved, d.len));
    REQUIRE(bc_encode(&repeated.packet, true, saved, sizeof saved, &n));
    REQUIRE(n == m && !memcmp(saved, encoded, n));
    return true;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    bc_wire_work_t *work = calloc(1, sizeof *work);
    REQUIRE(work);
    (void)bc_fuzz_case(work, data, size);
    bc_wire_clear(work);
    free(work);
    return 0;
}

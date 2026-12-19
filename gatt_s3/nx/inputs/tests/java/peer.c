// SPDX-License-Identifier: AGPL-3.0-only
/* Linux child of the Java cross-test. Only anonymous pipes carry test frames. */
#include "bc_crypto.h"
#include "bc_noise.h"
#include "bc_primitives.h"
#include "bc_private.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static bool pipe_endpoint(int fd)
{
    struct stat s;
    return fstat(fd, &s) == 0 && S_ISFIFO(s.st_mode);
}

static bool put(const uint8_t *p, size_t n)
{
    return fwrite(p, 1, n, stdout) == n && fflush(stdout) == 0;
}

static bool get(uint8_t *p, size_t n)
{
    return fread(p, 1, n, stdin) == n;
}

static bool run(bool initiator)
{
    bool ok = false;
    bc_noise_t channel = {0};
    uint8_t sk[32], pk[32], other[32], id[4], text[255], plain[BC_PRIVATE_MAX];
    uint8_t frame[BC_PRIVATE_MAX + BC_NOISE_OVERHEAD];
    size_t n = 0, m = 0;
    if (!bc_random32(sk) || !bc_x_public(sk, pk) || !get(other, 32) ||
        !put(pk, 32) || !bc_noise_init(&channel, initiator, sk, other)) goto cleanup;
    sodium_memzero(sk, sizeof sk);
    const size_t flights[3] = {32, 96, 64};
    for (unsigned i = 0; i < 3; ++i) {
        if (initiator == (i != 1)) {
            if (!bc_noise_write(&channel, NULL, 0, frame, sizeof frame, &n) ||
                n != flights[i] || !put(frame, n)) goto cleanup;
        } else {
            if (!get(frame, flights[i]) ||
                !bc_noise_read(&channel, frame, flights[i], NULL, 0, &n) || n) goto cleanup;
        }
    }
    if (!bc_noise_ready(&channel) || sodium_memcmp(other, channel.remote, 32) ||
        !put(channel.hash, 32)) goto cleanup;
    for (unsigned c = 0; c < 260; ++c) {
        size_t length = 1u + c % 255u;
        memset(text, 'C', length);
        for (unsigned j = 0, v = c; j < 4; ++j, v /= 10u) id[3 - j] = (uint8_t)('0' + v % 10u);
        bc_private_t item = { .type = BC_PRIVATE_MESSAGE, .message_id = {id, sizeof id},
                              .text = {text, length} };
        if (!bc_private_encode(&item, plain, sizeof plain, &m) || m != length + 9 ||
            !bc_noise_seal(&channel, plain, m, frame, sizeof frame, &n) ||
            n != length + 29 || !put(frame, n) || !get(frame, n) ||
            !bc_noise_open(&channel, frame, n, plain, sizeof plain, &m) ||
            !bc_private_decode(plain, m, &item)) goto cleanup;
        memset(text, 'J', length);
        if (item.type != BC_PRIVATE_MESSAGE || item.message_id.len != sizeof id ||
            item.text.len != length || sodium_memcmp(item.message_id.data, id, sizeof id) ||
            sodium_memcmp(item.text.data, text, length)) goto cleanup;
        if (bc_noise_open(&channel, frame, n, plain, sizeof plain, &m) || m) goto cleanup;
    }
    ok = true;
cleanup:
    bc_noise_clear(&channel);
    sodium_memzero(sk, sizeof sk);
    sodium_memzero(pk, sizeof pk);
    sodium_memzero(other, sizeof other);
    sodium_memzero(frame, sizeof frame);
    sodium_memzero(plain, sizeof plain);
    sodium_memzero(text, sizeof text);
    sodium_memzero(id, sizeof id);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "I") && strcmp(argv[1], "R")) ||
        !pipe_endpoint(0) || !pipe_endpoint(1) || sodium_init() < 0 ||
        setvbuf(stdin, NULL, _IONBF, 0) || setvbuf(stdout, NULL, _IONBF, 0)) return 1;
    return run(argv[1][0] == 'I') ? 0 : 1;
}

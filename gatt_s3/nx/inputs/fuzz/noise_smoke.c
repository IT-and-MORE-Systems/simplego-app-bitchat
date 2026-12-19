// SPDX-License-Identifier: AGPL-3.0-only
/* Deterministic host runner for the shared XX fuzz entry path. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

bool bc_fuzz_noise_case(const uint8_t *data, size_t size);

/* Repeatable mutation choices only. No production entropy is used here. */
static uint8_t choice(void)
{
    static uint32_t state = UINT32_C(0xb170fe02);
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return (uint8_t)state;
}

int main(void)
{
    size_t rejected = 0, controls = 0, mutations = 0;
    uint8_t input[2 + 256];
    for (size_t sweep = 0; sweep < 300; ++sweep) {
        for (unsigned lane = 0; lane < 4; ++lane) {
            for (unsigned op = 0; op < 10; ++op) {
                size_t len = sweep % 256;
                input[0] = (uint8_t)(lane | ((sweep & 1u) << 2));
                input[1] = (uint8_t)op;
                for (size_t i = 0; i < len; ++i) input[i + 2] = choice();
                bool dropped = bc_fuzz_noise_case(input, len + 2);
                if (op) {
                    ++mutations;
                    if (dropped) ++rejected;
                } else {
                    ++controls;
                    if (dropped) return EXIT_FAILURE;
                }
            }
        }
    }
    if (mutations != 10800 || rejected != mutations || controls != 1200) return EXIT_FAILURE;
    printf("noise_cases=%zu xx_cases=%zu transport_cases=%zu "
           "valid_controls=%zu mutations=%zu rejected=%zu\n",
           controls + mutations, (controls + mutations) * 3 / 4,
           (controls + mutations) / 4, controls, mutations, rejected);
    return 0;
}

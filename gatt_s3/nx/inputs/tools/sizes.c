// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_service.h"
#include <stdio.h>
int main(void)
{
    printf("Host sizes in bytes\n"
           "Wire workspace          %zu\n"
           "Fragment pool           %zu\n"
           "Reassembly output       %zu\n"
           "Relay cache             %zu\n"
           "Pending relay queue     %zu\n"
           "Peer bindings           %zu\n"
           "Local delivery digests  %zu\n"
           "Finished train records  %zu\n"
           "Mesh state total        %zu\n"
           "Remaining of 512 KiB    %zu\n",
           sizeof(bc_wire_work_t), sizeof(bc_frag_pool_t), sizeof(((bc_mesh_t *)0)->inner),
           sizeof(bc_relay_cache_t), sizeof(((bc_mesh_t *)0)->pending),
           sizeof(((bc_mesh_t *)0)->bindings), sizeof(((bc_mesh_t *)0)->recent),
           sizeof(((bc_mesh_t *)0)->finished),
           sizeof(bc_mesh_t), 512u * 1024u - sizeof(bc_mesh_t));
    size_t psram = sizeof(bc_mesh_t) + sizeof(bc_direct_cache_t) + sizeof(bc_direct_event_t)
                   + sizeof(bc_direct_frame_t);
    printf("XX state                %zu\n"
           "One session slot        %zu\n"
           "Session table internal  %zu\n"
           "Directed fragment cache %zu\n"
           "One result event        %zu\n"
           "One outbound frame      %zu\n"
           "Protocol PSRAM subset   %zu\n"
           "PSRAM left of 512 KiB   %zu\n",
           sizeof(bc_noise_t), sizeof(bc_session_t), sizeof(bc_direct_t),
           sizeof(bc_direct_cache_t), sizeof(bc_direct_event_t), sizeof(bc_direct_frame_t),
           psram, 512u * 1024u - psram);
    printf("History cache           %zu\n"
           "Exchange and snapshots  %zu\n"
           "TX slots                %zu\n"
           "Adapter state           %zu\n"
           "Complete external state %zu\n",
           sizeof(bc_history_t), sizeof(bc_exchange_t), sizeof(bc_tx_t) * BC_TX_DEPTH,
           sizeof(bc_radio_t), sizeof(bc_run_t));
    return 0;
}

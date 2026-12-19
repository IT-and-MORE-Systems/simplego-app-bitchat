# Linux service integration tests

The test executable links the production worker and public API to a simulated radio port. It runs with the other C tests. No BLE stack, device, serial port, IP network or persistent identity file is required. Processes exchange one simulated ATT value per local Unix socket record. The control socket synchronizes stages and compares full fingerprints through a separate path. No application packet is carried by that socket.

| Path | Evidence expected |
| --- | --- |
| Two endpoints, 512 bytes per value | Both endpoints discover one another, exchange signed public text and private text, verify the signing-key proof, and receive authenticated delivery receipts. The simulated radio returns busy once per endpoint, duplicates the public frame, sends a corrupted encrypted frame ahead of its original and then replays the original. |
| Two endpoints separated by a relay, 244 bytes per value | The relay has one simulated client link and one server link. There is no direct radio path between the endpoints. Both private directions require fragments. Only the endpoints may receive private callbacks. The relay must forward traffic with reduced TTL. |
| Two endpoints with public history enabled | Each radio accepts six outgoing public messages and withholds all live copies. A disconnect and slot reuse force a fresh sync. Only signed TTL-zero responses can reach the recipient. Each reply is duplicated. The receiver must deliver each recovered item once. A probabilistic filter can omit individual items. |

The lifecycle suite exercises memory denial, failed storage, missing time or entropy, radio failure, startup cancellation, stale link data, host policy rejection, pressure, restore, wipe failure and retry. A deliberately paused callback makes command saturation reproducible. Three concurrent snapshot readers then run across 16 start and stop cycles.

Success proves the exercised Linux service paths. The test cannot measure radio throughput, controller coexistence, target memory, entropy quality, real app interoperability or sealed storage. Its in-memory profile exists only in the test process. Diagnostic output contains state and count information only.

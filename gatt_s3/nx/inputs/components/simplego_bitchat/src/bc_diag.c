// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_diag.h"
atomic_uint nx_metrics[NX_COUNT];
atomic_uint bc_metrics[D_COUNT];
atomic_uint pv_metrics[PV_COUNT];
/* Single worker writer. Avoid non-lock-free 64-bit atomics on Xtensa. */
static struct { atomic_uint seq, hi, lo; } stamps[2];

/* One host-task producer. Publish sequence last and reject torn reads. */
static struct { atomic_uint seq, flags, codes, duration; } results[BC_GATT_ROWS];
static unsigned serial;
void bc_link_record(bc_link_result row)
{
    unsigned n=serial%BC_GATT_ROWS;
    atomic_store(&results[n].seq,0);
    atomic_store(&results[n].flags,row.role | (row.stage<<8) | (row.phase<<16) | (row.cause<<24));
    atomic_store(&results[n].codes,(row.status&65535u) | (row.reason<<16));
    atomic_store(&results[n].duration,row.ms);
    atomic_store(&results[n].seq,++serial);
    hit(D_gatt_disconnects);
}

bc_link_result bc_link_read(unsigned n)
{
    if (n>=BC_GATT_ROWS) return (bc_link_result){0};
    for (unsigned i=0; i<4; ++i) {
        unsigned seq=atomic_load(&results[n].seq);
        unsigned f=atomic_load(&results[n].flags), c=atomic_load(&results[n].codes);
        unsigned ms=atomic_load(&results[n].duration);
        if (seq && seq==atomic_load(&results[n].seq))
            return (bc_link_result){seq,f&255,(f>>8)&255,(f>>16)&255,f>>24,c&65535,c>>16,ms};
    }
    return (bc_link_result){0};
}

void bc_diag_reset(void)
{
    serial=0;
    for (unsigned i=0;i<NX_COUNT;++i) nx_set(i,0);
    for (unsigned i=0; i<PV_COUNT; ++i) atomic_store(&pv_metrics[i],0);
    for (unsigned i=0; i<BC_GATT_ROWS; ++i) atomic_store(&results[i].seq,0);
    for (unsigned i=0; i<D_COUNT; ++i) gauge(i,0);
    for (unsigned i=0; i<2; ++i) {
        atomic_store(&stamps[i].seq,0);
        atomic_store(&stamps[i].hi,0);
        atomic_store(&stamps[i].lo,0);
    }
}

void bc_stamp_record(bool pub, const uint8_t *wire)
{
    uint64_t stamp = 0;
    for (unsigned j=3; j<11; ++j) stamp = (stamp<<8) | wire[j];
    atomic_fetch_add(&stamps[pub].seq,1);
    atomic_store(&stamps[pub].hi,(unsigned)(stamp>>32));
    atomic_store(&stamps[pub].lo,(unsigned)stamp);
    atomic_fetch_add(&stamps[pub].seq,1);
}

uint64_t bc_stamp_read(bool pub)
{
    for (unsigned i=0; i<8; ++i) {
        unsigned before = atomic_load(&stamps[pub].seq);
        uint64_t value = (uint64_t)atomic_load(&stamps[pub].hi)<<32;
        value |= atomic_load(&stamps[pub].lo);
        if (!(before&1u) && before==atomic_load(&stamps[pub].seq)) return value;
    }
    return 0;
}

// SPDX-License-Identifier: AGPL-3.0-only
/* Exercise the actual single-peripheral adapter with the common fake SDK. */
#define main dual_role_test_entry
#include "test_adapter.c"
#undef main
#if !CONFIG_SGBC_TEST_INBOUND_ONLY || !CONFIG_IDF_TARGET_ESP32S3
#error Incorrect test profile
#endif

static void passive(void)
{
    assert(host.advertising && !host.scanning && !host.linking && !host.connected);
    assert(!host.disc_cb && !host.connect_cb && !host.subscriptions && !host.written);
    struct ble_gap_event scan={.type=BLE_GAP_EVENT_DISC};
    assert(!host.adv_cb(&scan,host.adv_arg));
    assert(!host.connected);
}

static void reject_extra(uint16_t h)
{
    struct ble_gap_event evt={.type=BLE_GAP_EVENT_CONNECT,.connect={.conn_handle=h}};
    host.desc[h].role=h==CENTRAL ? BLE_GAP_ROLE_MASTER : BLE_GAP_ROLE_SLAVE;
    host.desc[h].conn_handle=h;
    host.desc[h].peer_ota_addr.val[0]=(uint8_t)(h+1);
    unsigned n=host.disconnected;
    host.adv_cb(&evt,host.adv_arg);
    assert(host.disconnected==n+1 && !host.subscriptions && !gatt.mtu);
    struct ble_gap_event end={.type=BLE_GAP_EVENT_DISCONNECT,.disconnect={.conn=host.desc[h]}};
    host.adv_cb(&end,host.adv_arg);
}

static void roundtrip(unsigned cycle)
{
    bc_diag_reset();
    prepare(SGBC_POWER_BALANCED);
    ble_hs_cfg.sync_cb();
    step(1000);
    passive();
    reject_extra(CENTRAL);
    connect_peer(PERIPHERAL,23);
    step(100);
    assert(!host.advertising && !host.scanning);
    struct os_mbuf m={.len=80};
    memset(m.data,0x55,m.len);
    struct ble_gatt_access_ctxt ctx={.op=BLE_GATT_ACCESS_OP_WRITE_CHR,.om=&m};
    int (*access)(uint16_t,uint16_t,struct ble_gatt_access_ctxt *,void *)=host.chr->access_cb;
    if (cycle%2) subscribe(PERIPHERAL,true);
    else mtu(PERIPHERAL,517);
    step(50);
    assert(!bc_metrics[D_ready_peripheral] && access(PERIPHERAL,OUR_VALUE,&ctx,NULL));
    if (cycle%2) mtu(PERIPHERAL,517);
    else subscribe(PERIPHERAL,true);
    step(50);
    unsigned slot=get_slot(false,512);
    assert(slot==0 && !bc_metrics[D_ready_central] && bc_metrics[D_ready_peripheral]==1);
    uint32_t gen=view.link[slot].generation;
    reject_extra(SPARE);
    step(100);
    assert(!host.advertising && !host.scanning && view.link[slot].generation==gen);
    tagged(slot,BC_TAG_PUB|BC_FIRST|BC_LAST);
    assert(!host.notified && bc_metrics[D_drop_tx_no_ann]==1);
    tagged(slot,BC_TAG_ANN|BC_FIRST|BC_LAST);
    tagged(slot,BC_TAG_PUB|BC_FIRST|BC_LAST);
    tagged(slot,BC_TAG_PRIVATE|BC_FIRST|BC_LAST|BC_ACK);
    assert(pv_metrics[PV_ack_submit]==1 && !pv_metrics[PV_ack_submit_fail]);
    tagged(slot,BC_TAG_PUB|BC_FIRST|BC_SPLIT);
    tagged(slot,BC_TAG_PUB|BC_LAST|BC_SPLIT);
    assert(host.notified==5 && !host.written && !host.connected);
    for (unsigned j=0;j<3;j++) {
        assert(!access(PERIPHERAL,OUR_VALUE,&ctx,NULL));
        assert(host.received_slot==slot && host.received_generation==gen);
    }
    assert(host.received==3 && bc_metrics[D_rx_write]==4);
    assert(!bc_metrics[D_rx_notify] && !bc_metrics[D_write_submit]);
    assert(bc_metrics[D_tx_pub_complete]==2 && bc_metrics[D_tx_private_complete]==1);
    failure = MB_BUSY;
    tagged(slot, BC_TAG_PRIVATE|BC_FIRST|BC_LAST|BC_ACK);
    step(6500);
    failure = NONE;
    step(50);
    assert(pv_metrics[PV_ack_submit_fail]==1 && pv_metrics[PV_ack_submit]==1);
    assert(access(SPARE,OUR_VALUE,&ctx,NULL));
    ctx.offset=1;
    assert(access(PERIPHERAL,OUR_VALUE,&ctx,NULL)==BLE_ATT_ERR_INVALID_OFFSET);
    disconnect_peer(PERIPHERAL);
    step(500);
    passive();
    connect_peer(PERIPHERAL,247);
    subscribe(PERIPHERAL,true);
    step(100);
    assert(get_slot(false,244)==0 && view.link[0].generation!=gen);
    assert(bc_radio_send(&radio,0,gen,host.expected,80)==BC_TX_DROP);
    tagged(0,BC_TAG_PUB|BC_FIRST|BC_LAST);
    assert(host.notified==5);
    subscribe(PERIPHERAL,false);
    disconnect_peer(PERIPHERAL);
    step(500);
    passive();
    connect_peer(PERIPHERAL,23);
    step(16000);
    assert(bc_metrics[D_link_timeout]==1 && !host.scanning && !host.linking);
    stop();
    assert(!host.scanning && !host.advertising && !host.written && !host.connected);
}

int main(void)
{
    for (unsigned n=0;n<100;n++) roundtrip(n);
    puts("PASS inbound-only S3 cycles=100 notifications=500 accepted_writes=300 scans=0 outbound=0");
    return 0;
}

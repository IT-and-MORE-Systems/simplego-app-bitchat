// SPDX-License-Identifier: AGPL-3.0-only
static void receive(bc_run_t *s)
{
    bc_attr_t *a = &s->attr;
    ++s->stats.packets_in;
    if (a->slot >= BC_RADIO_LINKS || !a->generation ||
        a->generation != s->view.link[a->slot].generation) {
        do { hit(D_drop_rx_generation); ++s->stats.packets_dropped; } while (0);
        return;
    }
    bc_neighbor_t *nb = s->neighbors + a->slot;
    if (s->now - nb->start >= 1000u) {
        nb->start = s->now;
        nb->inputs = 0;
    }
    bc_decoded_t d;
    if (nb->inputs >= 100u) {
        do { hit(D_drop_rx_budget); ++s->stats.packets_dropped; } while (0);
        return;
    }
    ++nb->inputs;
    if (!bc_decode(&s->mesh.work, a->data, a->len, &d)) {
        do { hit(D_drop_rx_decode); ++s->stats.packets_dropped; } while (0);
        return;
    }
    bc_link_t l = link_for(s, a->slot);
    const bc_packet_t *p = &d.packet;
    bool sync = p->type == BC_SYNC || p->rsr;
    if (!sync && p->type == BC_FRAGMENT && !p->ttl) {
        bc_frag_view_t f;
        sync = bc_frag_parse(d.data, d.len, &f) && f.original_type == BC_SYNC;
    }
    if (!sync && p->type == BC_FRAGMENT) {
        bc_frag_view_t part;
        if (bc_frag_parse(d.data,d.len,&part) && part.original_type == BC_PUBLIC) {
            nx_hit(NX_rx_parts);
            nx_set(NX_rx_total,part.total);
        }
    }
    bool direct = p->recipient && same(p->recipient, l.self, 8);
    if (!sync && direct && (p->type == BC_FRAGMENT || p->type == BC_ENCRYPTED ||
                           p->type == BC_HANDSHAKE)) {
        private_input(s, &l, &d);
        return;
    }
    bc_rx_t v = {0};
    bc_rx_status_t status;
    if (sync) {
        if (!history(s) || !nb->identified) {
            do { hit(D_drop_rx_sync); ++s->stats.packets_dropped; } while (0);
            return;
        }
        status = bc_history_receive(&s->history, &s->mesh, &l, nb->id, a->generation,
                                    a->data, a->len, &v);
    } else {
        if (l.relay) {
            uint8_t bytes[32];
            if (!bc_random32(bytes)) {
                do { hit(D_drop_rx_entropy); ++s->stats.packets_dropped; } while (0);
                return;
            }
            memcpy(&l.jitter, bytes, sizeof l.jitter);
            sodium_memzero(bytes, sizeof bytes);
        }
        status = bc_mesh_ingest(&s->mesh, &l, a->data, a->len, &v);
    }
    if (status == BC_REJECTED) do { hit(D_drop_rx_mesh); ++s->stats.packets_dropped; } while (0);
    if (status == BC_DUPLICATE) { hit(D_rx_duplicate); ++s->stats.duplicates; }
    if (status == BC_DISCOVERED) hit(D_rx_ann_valid);
    if (status == BC_RECEIVED) hit(D_rx_pub_valid);
    if (status == BC_DISCOVERED) observe(s, a->slot, &v, !sync && p->ttl == 7);
    else if (status == BC_RECEIVED) {
        if (v.reassembled) {
            nx_hit(NX_rx_complete);
            nx_set(NX_rx_compressed,v.decoded.packet.compressed);
            nx_set(NX_rx_wire_payload,v.decoded.packet.wire_len);
        }
        int i = peer_index(s, v.decoded.packet.sender);
        uint8_t fp[32];
        if (i < 0 || !bc_fingerprint(s->mesh.bindings[i].noise, fp) ||
            !deliver(s, fp, false, v.decoded.packet.timestamp, v.text))
            do { hit(D_drop_rx_callback); ++s->stats.packets_dropped; } while (0);
        sodium_memzero(fp, sizeof fp);
    } else return;
    if (!sync && history(s) && !v.reassembled)
        (void)bc_history_note(&s->history, &s->mesh, a->data, a->len, s->utc);
}

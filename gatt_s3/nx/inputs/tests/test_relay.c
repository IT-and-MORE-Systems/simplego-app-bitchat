// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_relay.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "Relay check failed on line %d\n", __LINE__); exit(EXIT_FAILURE); \
} } while (0)

static bc_relay_meta_t example(void)
{
    return (bc_relay_meta_t){
        .type = 2, .ttl = 7, .enabled = true, .admitted = true, .verified = true,
        .links = 7, .ingress = 1
    };
}

static uint32_t mask(unsigned n)
{
    return n == 32 ? UINT32_MAX : (UINT32_C(1) << n) - 1u;
}

static unsigned size_of_set(uint32_t bits)
{
    unsigned n = 0;
    for (unsigned i = 0; i < 32; ++i) n += (bits >> i) & 1u;
    return n;
}

static void check_policies(void)
{
    uint8_t key[32] = {1};
    bc_relay_plan_t p;
    bc_relay_meta_t m = example();
    /* Exhaust every incoming TTL octet and every possible degree. */
    for (unsigned degree = 1; degree <= 32; ++degree) {
        m.links = mask(degree);
        for (unsigned t = 0; t <= 255; ++t) {
            m.ttl = (uint8_t)t;
            bool planned = bc_relay_plan(&m, key, &p);
            CHECK(planned == (degree > 1 && t > 1));
            if (!planned) {
                CHECK(!p.ttl && !p.delay_ms && !p.ticket && !p.targets);
                continue;
            }
            unsigned cap = degree >= 6 ? 5 : degree >= 3 ? 6 : 7;
            CHECK(p.ttl == (t > cap ? cap : t) - 1u);
            CHECK(p.delay_ms == (degree <= 2 ? 10 : degree <= 5 ? 60 : degree <= 9 ? 80 : 100));
            CHECK(p.targets && !(p.targets & (m.ingress | ~m.links)) && !p.ticket);
            unsigned k = 1;
            while ((UINT32_C(1) << (k - 1)) < degree - 1u) ++k;
            CHECK(size_of_set(p.targets) == k);
        }
    }

    m = example();
    m.jitter = UINT32_MAX;
    const unsigned degrees[] = {2,3,5,6,9,10,32};
    const unsigned upper[] = {40,150,150,180,180,220,220};
    for (size_t i = 0; i < sizeof(degrees) / sizeof(*degrees); ++i) {
        m.links = mask(degrees[i]);
        CHECK(bc_relay_plan(&m, key, &p) && p.delay_ms == upper[i]);
    }
    m.type = 1;
    CHECK(bc_relay_plan(&m, key, &p) && p.ttl == 4 && p.targets == UINT32_MAX - 1u);
    m.links = 31;
    CHECK(bc_relay_plan(&m, key, &p) && p.ttl == 6 && p.targets == 30);
    m.type = 0x29;
    CHECK(bc_relay_plan(&m, key, &p) && p.delay_ms == 25 && p.ttl == 6 && p.targets == 30);
    m.type = 0x20;
    m.original_type = 2;
    m.verified = false;
    CHECK(!bc_relay_plan(&m, key, &p));
    m.allow_opaque = true;
    m.links = 63;
    CHECK(bc_relay_plan(&m, key, &p) && p.delay_ms == 25 && p.ttl == 4 && p.targets == 62);
    m.original_type = 0x11;
    CHECK(!bc_relay_plan(&m, key, &p));
    m.directed = true;
    CHECK(bc_relay_plan(&m, key, &p) && p.delay_ms == 60 && p.ttl == 6 && p.targets == 62);
    m.original_type = 0;
    m.type = 0x10;
    CHECK(bc_relay_plan(&m, key, &p) && p.delay_ms == 35 && p.ttl == 6);
    m.jitter = 0;
    CHECK(bc_relay_plan(&m, key, &p) && p.delay_ms == 10);
    m.type = 0x11;
    CHECK(bc_relay_plan(&m, key, &p) && p.delay_ms == 20 && p.targets == 62);
    m.direct = 8;
    CHECK(bc_relay_plan(&m, key, &p) && p.targets == 8);
    m.routed = true;
    CHECK(!bc_relay_plan(&m, key, &p));
    m.route_valid = true;
    m.next_hop = 32;
    CHECK(bc_relay_plan(&m, key, &p) && !p.delay_ms && p.ttl == 6 && p.targets == 32);
    m.next_hop = 0;
    m.direct = 0;
    CHECK(bc_relay_plan(&m, key, &p) && p.targets == 62 && p.delay_ms == 20);
    m.next_hop = m.ingress;
    CHECK(!bc_relay_plan(&m, key, &p));
    m.next_hop = 6;
    CHECK(!bc_relay_plan(&m, key, &p));

    m = example();
    m.links = 63;
    m.directed = true;
    m.type = 0x22;
    CHECK(bc_relay_plan(&m, key, &p) && p.targets == 62 && p.ttl == 4 && p.delay_ms == 80);
    m.verified = false;
    m.allow_opaque = true;
    CHECK(!bc_relay_plan(&m, key, &p));
    const uint8_t directed[] = {0x04, 0x10, 0x11, 0x26, 0x27};
    for (size_t i = 0; i < sizeof(directed); ++i) {
        m.type = directed[i];
        CHECK(bc_relay_plan(&m, key, &p) && p.targets == 62 && p.ttl == 6);
        m.allow_opaque = false;
        CHECK(!bc_relay_plan(&m, key, &p));
        m.allow_opaque = true;
    }

    /* Separate fanout quotas for the two BLE roles. */
    m = example();
    m.links = 511;
    m.central = 31;
    for (unsigned i = 0; i < 32; ++i) key[i] = (uint8_t)(32 - i);
    CHECK(bc_relay_plan(&m, key, &p) && p.targets == (4u|8u|16u|64u|128u|256u));
    m.ingress = UINT32_C(1) << 31;
    m.links = m.ingress | 1u;
    m.central = 0;
    CHECK(bc_relay_plan(&m, key, &p) && p.targets == 1);
}

static void check_rejections(bc_relay_cache_t *c)
{
    const uint8_t key[32] = {1};
    bc_relay_plan_t p;
    bc_relay_meta_t m = example();
    CHECK(!bc_relay_plan(NULL, key, &p));
    CHECK(!bc_relay_plan(&m, NULL, &p));
    CHECK(!bc_relay_plan(&m, key, NULL));
    CHECK(bc_relay_offer(NULL, &m, key, 100, &p) == BC_RELAY_DROP);
    CHECK(bc_relay_offer(c, NULL, key, 100, &p) == BC_RELAY_DROP);
    CHECK(bc_relay_offer(c, &m, NULL, 100, &p) == BC_RELAY_DROP);
    CHECK(bc_relay_offer(c, &m, key, 100, NULL) == BC_RELAY_DROP);
    CHECK(bc_relay_take(c, 0, 7, 100, &p) == BC_RELAY_DROP);
    CHECK(bc_relay_take(c, UINT64_MAX, 7, 100, &p) == BC_RELAY_DROP);
    CHECK(bc_relay_take(c, 3, 7, 100, NULL) == BC_RELAY_DROP);
    CHECK(bc_relay_take(NULL, 3, 7, 100, &p) == BC_RELAY_DROP);
    bc_relay_reset(NULL);

#define REJECT(field, value) do { m = example(); m.field = value; \
    CHECK(bc_relay_offer(c, &m, key, 100, &p) == BC_RELAY_DROP); \
    CHECK(!p.ticket && !p.targets && !p.ttl); } while (0)
    REJECT(enabled, false);
    REJECT(admitted, false);
    REJECT(verified, false);
    REJECT(sender_self, true);
    REJECT(recipient_self, true);
    REJECT(reassembled, true);
    REJECT(ingress, 0);
    REJECT(ingress, 3);
    REJECT(ingress, 8);
    REJECT(central, 8);
    REJECT(next_hop, 2);
    REJECT(direct, 2);
    REJECT(directed, true);
    REJECT(type, 0x21);
    REJECT(type, 0x23);
    REJECT(type, 0x28);
    REJECT(type, 0xff);
    REJECT(original_type, 2);
    REJECT(ttl, 1);
    REJECT(ttl, 0);
#undef REJECT
    m = example();
    m.allow_opaque = true;
    m.verified = false;
    CHECK(!bc_relay_plan(&m, key, &p)); /* Cannot waive signed public verification. */
    m.type = 0x20;
    const uint8_t prohibited[] = {0, 0x20, 0x21, 0x23, 0x28, 0xff};
    for (size_t i = 0; i < sizeof(prohibited); ++i) {
        m.original_type = prohibited[i];
        CHECK(!bc_relay_plan(&m, key, &p));
    }
    CHECK(!c->issued[0] && !c->issued[1]);
}

static void check_tickets(bc_relay_cache_t *c)
{
    uint8_t key[32] = {7};
    bc_relay_plan_t p;
    bc_relay_meta_t m = example();
    CHECK(bc_relay_offer(c, &m, key, 100, &p) == BC_RELAY_SCHEDULED);
    const uint64_t first = p.ticket;
    CHECK(first && p.delay_ms == 60);
    CHECK(bc_relay_take(c, first, 7, 159, &p) == BC_RELAY_WAIT);
    CHECK(p.delay_ms == 1 && !p.targets);
    m.ttl = 3;
    CHECK(bc_relay_offer(c, &m, key, 159, &p) == BC_RELAY_DUPLICATE);
    m.ingress = 2;
    m.verified = false;
    CHECK(bc_relay_offer(c, &m, key, 159, &p) == BC_RELAY_DROP);
    m.verified = true;
    CHECK(bc_relay_offer(c, &m, key, 159, &p) == BC_RELAY_CANCELLED);
    CHECK(p.ticket == first && !p.targets);
    CHECK(bc_relay_take(c, first, 7, 160, &p) == BC_RELAY_DROP);
    key[31]++;
    CHECK(bc_relay_offer(c, &m, key, 160, &p) == BC_RELAY_SCHEDULED);
    uint64_t second = p.ticket;
    CHECK(bc_relay_take(c, second, 7, 159, &p) == BC_RELAY_DROP);
    CHECK(bc_relay_take(c, second, 6, 220, &p) == BC_RELAY_SEND);
    CHECK(p.ttl == 2 && p.targets == 4 && p.ticket == second);
    CHECK(bc_relay_take(c, second, 7, 221, &p) == BC_RELAY_DROP);
    CHECK(bc_relay_offer(c, &m, key, 160 + BC_RELAY_SEEN_MS, &p) == BC_RELAY_DUPLICATE);
    CHECK(bc_relay_offer(c, &m, key, 161 + BC_RELAY_SEEN_MS, &p) == BC_RELAY_SCHEDULED);
    CHECK(bc_relay_take(c, p.ticket, 7, 300162 + BC_RELAY_INGRESS_MS, &p) == BC_RELAY_DROP);

    bc_relay_reset(c);
    m = example();
    m.type = 0x20;
    m.original_type = 2;
    m.verified = false;
    m.allow_opaque = true;
    CHECK(bc_relay_offer(c, &m, key, 0, &p) == BC_RELAY_SCHEDULED);
    second = p.ticket;
    m.ingress = 2;
    CHECK(bc_relay_offer(c, &m, key, 1, &p) == BC_RELAY_DUPLICATE);
    CHECK(bc_relay_take(c, second, 7, 8, &p) == BC_RELAY_SEND && p.targets == 4);
    CHECK(bc_relay_offer(c, &m, key, BC_RELAY_INGRESS_MS, &p) == BC_RELAY_DUPLICATE);
    CHECK(bc_relay_offer(c, &m, key, BC_RELAY_INGRESS_MS + 1, &p) == BC_RELAY_SCHEDULED);
    CHECK(bc_relay_take(c, p.ticket, m.ingress, BC_RELAY_INGRESS_MS + 9, &p) == BC_RELAY_DROP);

    m = example();
    m.type = 0x11;
    m.directed = true;
    CHECK(bc_relay_offer(c, &m, key, 4000, &p) == BC_RELAY_SCHEDULED);
    second = p.ticket;
    m.ingress = 2;
    CHECK(bc_relay_offer(c, &m, key, 4001, &p) == BC_RELAY_DUPLICATE);
    CHECK(bc_relay_take(c, second, 7, 4020, &p) == BC_RELAY_SEND && p.targets == 4);
    key[31]++;
    m.next_hop = 4;
    m.routed = m.route_valid = true;
    CHECK(bc_relay_offer(c, &m, key, 4021, &p) == BC_RELAY_SCHEDULED);
    CHECK(bc_relay_take(c, p.ticket, 7, 4021, &p) == BC_RELAY_SEND && p.targets == 4);
}

static void check_capacity(bc_relay_cache_t *c)
{
    bc_relay_reset(c);
    bc_relay_plan_t p;
    bc_relay_meta_t m = example();
    uint8_t key[32] = {0x13};
    CHECK(bc_relay_offer(c, &m, key, 0, &p) == BC_RELAY_SCHEDULED);
    uint64_t oldest = p.ticket;
    /* Deliberate one-bucket concentration exercises every collision link. */
    for (unsigned i = 1; i < BC_RELAY_SEEN_COUNT; ++i) {
        key[30] = (uint8_t)(i >> 8);
        key[31] = (uint8_t)i;
        CHECK(bc_relay_offer(c, &m, key, 0, &p) == BC_RELAY_SCHEDULED);
    }
    m.type = 0x20;
    m.original_type = 2;
    uint64_t first_fragment = 0;
    for (unsigned i = 0; i <= BC_RELAY_FRAGMENT_COUNT; ++i) {
        key[30] = 0;
        key[31] = (uint8_t)i;
        CHECK(bc_relay_offer(c, &m, key, 0, &p) == BC_RELAY_SCHEDULED);
        if (!i) first_fragment = p.ticket;
    }
    CHECK(bc_relay_take(c, first_fragment, 7, 8, &p) == BC_RELAY_DROP);
    m = example();
    key[31] = 0;
    CHECK(bc_relay_offer(c, &m, key, 9, &p) == BC_RELAY_DUPLICATE);
    key[30] = 8;
    CHECK(bc_relay_offer(c, &m, key, 10, &p) == BC_RELAY_SCHEDULED);
    CHECK(bc_relay_take(c, oldest, 7, 60, &p) == BC_RELAY_DROP);
    key[30] = 0;
    CHECK(bc_relay_offer(c, &m, key, 60, &p) == BC_RELAY_SCHEDULED);
    const uint64_t current = p.ticket;
    m.ingress = 2;
    CHECK(bc_relay_offer(c, &m, key, 61, &p) == BC_RELAY_CANCELLED && p.ticket == current);
    key[30] = 11;
    CHECK(bc_relay_offer(c, &m, key, UINT64_MAX - 60u, &p) == BC_RELAY_SCHEDULED);
    CHECK(bc_relay_take(c, p.ticket, 7, UINT64_MAX, &p) == BC_RELAY_SEND);
    CHECK(bc_relay_offer(c, &m, key, 0, &p) == BC_RELAY_DROP);
    bc_relay_reset(c);
    const unsigned char *bytes = (const unsigned char *)c;
    for (size_t i = 0; i < sizeof(*c); ++i) CHECK(bytes[i] == 0);
}

int main(void)
{
    bc_relay_cache_t *cache = calloc(1, sizeof(*cache));
    CHECK(cache && sizeof(*cache) <= 65536u);
    check_policies();
    check_rejections(cache);
    check_tickets(cache);
    check_capacity(cache);
    printf("Relay PASS ttl_degree_pairs=8192 cache_bytes=%zu\n", sizeof(*cache));
    free(cache);
    return 0;
}

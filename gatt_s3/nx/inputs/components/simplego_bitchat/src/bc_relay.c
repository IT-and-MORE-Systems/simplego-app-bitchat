// SPDX-License-Identifier: AGPL-3.0-only
#include "bc_relay.h"
#include "bc_crypto.h"

#include <stddef.h>
#include <string.h>

enum {
    ANNOUNCE = 0x01, MESSAGE = 0x02, LEAVE = 0x03, COURIER = 0x04,
    HANDSHAKE = 0x10, ENCRYPTED = 0x11, FRAGMENT = 0x20, FILE_DATA = 0x22,
    PREKEY = 0x24, GROUP = 0x25, PING = 0x26, PONG = 0x27, VOICE = 0x29,
    MAX_TTL = 7, DENSE = 6, PENDING = 1, CANCELLABLE = 2,
    ENTRY_COUNT = BC_RELAY_SEEN_COUNT + BC_RELAY_FRAGMENT_COUNT
};

_Static_assert(sizeof(bc_relay_cache_t) <= 64u * 1024u, "Relay cache exceeds PSRAM share");
_Static_assert(ENTRY_COUNT < UINT16_MAX, "Bucket references use one-based uint16_t");

static bool single(uint32_t bits)
{
    return bits && !(bits & (bits - 1u));
}

static unsigned count(uint32_t bits)
{
    unsigned n = 0;
    while (bits) {
        bits &= bits - 1u;
        ++n;
    }
    return n;
}

/* A confirmed sender is mandatory for whole public packets. A transit node
 * cannot authenticate an unsigned fragment or the inner Noise ciphertext.
 * The owner must explicitly opt in after enforcing structural and rate checks. */
static bool admissible(const bc_relay_meta_t *m)
{
    if (!m || !m->enabled || !m->admitted || m->sender_self || m->recipient_self ||
        m->reassembled || !m->ttl || !single(m->ingress) ||
        ((m->ingress | m->central | m->direct | m->next_hop) & ~m->links) ||
        (m->direct && (!m->directed || !single(m->direct))) ||
        (m->next_hop && (!m->routed || !single(m->next_hop))) ||
        (m->routed && (!m->directed || !m->route_valid))) {
        return false;
    }
    const bool fragment = m->type == FRAGMENT;
    if (!fragment && m->original_type) return false;
    bool opaque = fragment;
    switch (fragment ? m->original_type : m->type) {
    case ANNOUNCE: case MESSAGE: case LEAVE: case VOICE: case PREKEY: case GROUP:
        if (m->directed) return false;
        break;
    case FILE_DATA:
        break;
    case HANDSHAKE: case ENCRYPTED: case COURIER: case PING: case PONG:
        if (!m->directed) return false;
        opaque = true;
        break;
    default:
        /* Also blocks nested fragments, REQUEST_SYNC, Nostr and location posts. */
        return false;
    }
    return m->verified || (opaque && m->allow_opaque);
}

static bool cancellable(const bc_relay_meta_t *m)
{
    return !m->directed && m->type != FRAGMENT && m->type != VOICE;
}

/* Each peer's slot indexes one byte of the supplied digest. Lower ranks win.
 * Slots with equal ranks are ordered by index. The selection is link-local. */
static uint32_t subset(uint32_t mask, const uint8_t key[32])
{
    unsigned n = count(mask);
    if (n <= 3u) return mask;
    unsigned k = 1;
    for (unsigned v = n - 1u; v; v >>= 1) ++k;
    uint32_t selected = 0;
    for (unsigned take = 0; take < k; ++take) {
        unsigned rank = 256;
        uint32_t winner = 0;
        for (unsigned i = 0; i < 32u; ++i) {
            const uint32_t bit = UINT32_C(1) << i;
            if ((mask & bit) && key[i] < rank) {
                winner = bit;
                rank = key[i];
            }
        }
        selected |= winner;
        mask &= ~winner;
    }
    return selected;
}

static uint8_t delay(uint32_t sample, unsigned lo, unsigned hi)
{
    return (uint8_t)(lo + (((uint64_t)sample * (hi + 1u - lo)) >> 32));
}

static bool choose(const bc_relay_meta_t *m, const uint8_t key[32], bc_relay_plan_t *out)
{
    if (m->ttl <= 1u) return false;
    uint32_t targets = m->links & ~m->ingress;
    if (m->next_hop) {
        targets &= m->next_hop;
    } else if (m->direct) {
        targets &= m->direct;
    } else if (cancellable(m) && m->type != ANNOUNCE) {
        targets = subset(targets & m->central, key) | subset(targets & ~m->central, key);
    }
    if (!targets) return false;
    const unsigned degree = count(m->links);
    uint8_t limit = MAX_TTL;
    uint8_t wait;
    if (m->next_hop) {
        wait = 0;
    } else if (m->type == HANDSHAKE) {
        wait = delay(m->jitter, 10, 35);
    } else if (m->directed && m->type != FILE_DATA) {
        wait = delay(m->jitter, 20, 60);
    } else if (m->type == FRAGMENT || m->type == VOICE) {
        if (degree >= DENSE) limit = 5;
        wait = delay(m->jitter, 8, 25);
    } else {
        /* Signed legacy files use the ordinary TTL and jitter even if
         * directed. The directed fanout rule still applies. */
        if (degree >= DENSE) limit = 5;
        else if (degree > 2u && m->type != ANNOUNCE) limit = 6;
        if (degree <= 2u) wait = delay(m->jitter, 10, 40);
        else if (degree < DENSE) wait = delay(m->jitter, 60, 150);
        else if (degree < 10u) wait = delay(m->jitter, 80, 180);
        else wait = delay(m->jitter, 100, 220);
    }
    out->ttl = (uint8_t)((m->ttl < limit ? m->ttl : limit) - 1u);
    out->delay_ms = wait;
    out->targets = targets;
    return true;
}

bool bc_relay_plan(const bc_relay_meta_t *m, const uint8_t key[32], bc_relay_plan_t *out)
{
    if (!out) return false;
    *out = (bc_relay_plan_t){0};
    return key && admissible(m) && choose(m, key, out);
}

/* Digest lookup is indexed using public bits. Compare all bytes of every
 * candidate. No packet data, keys or source identities are stored. */
static unsigned bucket(const uint8_t key[32])
{
    return (((unsigned)key[0] << 8) | key[1]) % BC_RELAY_BUCKETS;
}

static unsigned capacity(unsigned group)
{
    return group ? BC_RELAY_FRAGMENT_COUNT : BC_RELAY_SEEN_COUNT;
}

static unsigned base(unsigned group)
{
    return group ? BC_RELAY_SEEN_COUNT : 0u;
}

/* All hash chains are one-based. Zero means no entry. Chains are bounded
 * even if a hostile sender concentrates every digest in one bucket. */
static bool unlink_entry(bc_relay_cache_t *c, unsigned index)
{
    uint16_t *p = &c->heads[bucket(c->entries[index].digest)];
    for (unsigned n = 0; n < ENTRY_COUNT && *p && *p <= ENTRY_COUNT; ++n) {
        if (*p == index + 1u) {
            *p = c->entries[index].chain;
            return true;
        }
        p = &c->entries[*p - 1u].chain;
    }
    return false;
}

/* A ticket encodes the FIFO generation and its pool. Each slot contains the
 * most recent generation assigned to that position in its ring. */
static uint64_t current_ticket(const bc_relay_cache_t *c, unsigned group, unsigned index)
{
    uint64_t latest = c->issued[group];
    if (!latest) return 0;
    const unsigned cap = capacity(group);
    const unsigned newest = (unsigned)((latest - 1u) % cap);
    const unsigned distance = (newest + cap - (index - base(group))) % cap;
    return latest > distance ? ((latest - distance) << 1) | group : 0;
}

bc_relay_result_t bc_relay_offer(bc_relay_cache_t *c, const bc_relay_meta_t *m,
                                 const uint8_t key[32], uint64_t now_ms, bc_relay_plan_t *out)
{
    if (!out) return BC_RELAY_DROP;
    *out = (bc_relay_plan_t){0};
    if (!c || !key || !admissible(m) || now_ms < c->last_ms) return BC_RELAY_DROP;
    c->last_ms = now_ms;
    const unsigned group = m->type == FRAGMENT;
    const unsigned cap = capacity(group);
    const unsigned start = base(group);
    const uint64_t lifetime = group ? BC_RELAY_INGRESS_MS : BC_RELAY_SEEN_MS;
    const unsigned bin = bucket(key);
    unsigned ref = c->heads[bin];
    for (unsigned n = 0; ref; ++n) {
        if (n >= ENTRY_COUNT || ref > ENTRY_COUNT) return BC_RELAY_DROP;
        const unsigned i = ref - 1u;
        bc_relay_entry_t *e = &c->entries[i];
        ref = e->chain;
        if (i < start || i >= start + cap || now_ms - e->born > lifetime ||
            sodium_memcmp(e->digest, key, BC_RELAY_KEY_BYTES) != 0) continue;
        const bool different = !(e->ingress & m->ingress);
        e->ingress |= m->ingress;
        e->targets &= ~m->ingress;
        if ((e->flags & PENDING) &&
            (!e->targets || (different && (e->flags & CANCELLABLE) &&
                             cancellable(m) && count(m->links) > 2u))) {
            e->flags &= (uint8_t)~PENDING;
            out->ticket = current_ticket(c, group, i);
            return BC_RELAY_CANCELLED;
        }
        return BC_RELAY_DUPLICATE;
    }
    if (c->issued[group] >= (UINT64_MAX >> 1)) return BC_RELAY_DROP;
    bc_relay_plan_t plan = {0};
    if (!choose(m, key, &plan)) return BC_RELAY_DROP;
    const unsigned slot = start + (unsigned)(c->issued[group] % cap);
    if (c->issued[group] >= cap && !unlink_entry(c, slot)) return BC_RELAY_DROP;
    bc_relay_entry_t *e = &c->entries[slot];
    e->born = now_ms;
    memcpy(e->digest, key, BC_RELAY_KEY_BYTES);
    e->targets = plan.targets;
    e->ingress = m->ingress;
    e->ttl = plan.ttl;
    e->delay = plan.delay_ms;
    e->flags = PENDING | (cancellable(m) ? CANCELLABLE : 0);
    e->chain = c->heads[bin];
    c->heads[bin] = (uint16_t)(slot + 1u);
    plan.ticket = (++c->issued[group] << 1) | group;
    *out = plan;
    return BC_RELAY_SCHEDULED;
}

bc_relay_result_t bc_relay_take(bc_relay_cache_t *c, uint64_t ticket,
                                uint32_t live_links, uint64_t now_ms, bc_relay_plan_t *out)
{
    if (!out) return BC_RELAY_DROP;
    *out = (bc_relay_plan_t){0};
    if (!c || ticket < 2u || now_ms < c->last_ms) return BC_RELAY_DROP;
    const unsigned group = (unsigned)(ticket & 1u);
    const uint64_t sequence = ticket >> 1;
    const unsigned cap = capacity(group);
    if (sequence > c->issued[group] || c->issued[group] - sequence >= cap) return BC_RELAY_DROP;
    bc_relay_entry_t *e = &c->entries[base(group) + (unsigned)((sequence - 1u) % cap)];
    if (!(e->flags & PENDING)) return BC_RELAY_DROP;
    c->last_ms = now_ms;
    const uint64_t age = now_ms - e->born;
    e->targets &= live_links & ~e->ingress;
    if (!e->targets || age > BC_RELAY_INGRESS_MS) {
        e->flags &= (uint8_t)~PENDING;
        return BC_RELAY_DROP;
    }
    out->ticket = ticket;
    if (age < e->delay) {
        out->delay_ms = (uint8_t)(e->delay - age);
        return BC_RELAY_WAIT;
    }
    e->flags &= (uint8_t)~PENDING;
    out->targets = e->targets;
    out->ttl = e->ttl;
    return BC_RELAY_SEND;
}

void bc_relay_reset(bc_relay_cache_t *c)
{
    if (c) sodium_memzero(c, sizeof(*c));
}

/*
 * esphome-tailcat: the tailnet packet filter, rules and matching. See include/ml_filter.h.
 * Pure C: no ESP-IDF, so test/ml_filter_test.c builds it on the host.
 */
#include "ml_filter.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t lo, hi;        /* inclusive, host byte order */
} v4range_t;

typedef struct {
    v4range_t ip;
    uint16_t first, last;
} dst_t;

typedef struct {
    v4range_t *src;
    size_t nsrc, capsrc;
    dst_t *dst;
    size_t ndst, capdst;
    uint32_t proto[8];      /* bitmap of IP protocol numbers */
    bool proto_listed;      /* IPProto had entries (even ignored ones) */
} rule_t;

struct ml_filter_rules {
    rule_t *rules;
    size_t n, cap;
    bool failed;
};

/* ---- parsing ------------------------------------------------------------------------- */

/* Parse a dotted IPv4 address of exactly s[0..len). */
static bool parse_v4(const char *s, size_t len, uint32_t *out) {
    uint32_t v = 0;
    int parts = 0;
    size_t i = 0;
    while (parts < 4) {
        if (i >= len || s[i] < '0' || s[i] > '9') return false;
        uint32_t part = 0;
        size_t digits = 0;
        while (i < len && s[i] >= '0' && s[i] <= '9') {
            part = part * 10 + (uint32_t)(s[i] - '0');
            if (++digits > 3 || part > 255) return false;
            i++;
        }
        v = (v << 8) | part;
        parts++;
        if (parts < 4) {
            if (i >= len || s[i] != '.') return false;
            i++;
        }
    }
    if (i != len) return false;
    *out = v;
    return true;
}

static bool parse_range(const char *s, v4range_t *out) {
    if (!s) return false;
    size_t len = strlen(s);
    if (len == 1 && s[0] == '*') {
        out->lo = 0;
        out->hi = 0xFFFFFFFFu;
        return true;
    }
    const char *slash = memchr(s, '/', len);
    const char *dash = memchr(s, '-', len);
    if (slash) {
        uint32_t ip;
        if (!parse_v4(s, (size_t)(slash - s), &ip)) return false;
        const char *b = slash + 1;
        size_t blen = len - (size_t)(b - s);
        if (blen < 1 || blen > 2) return false;
        unsigned bits = 0;
        for (size_t i = 0; i < blen; i++) {
            if (b[i] < '0' || b[i] > '9') return false;
            bits = bits * 10 + (unsigned)(b[i] - '0');
        }
        if (bits > 32) return false;
        uint32_t mask = bits == 0 ? 0 : 0xFFFFFFFFu << (32 - bits);
        out->lo = ip & mask;
        out->hi = out->lo | ~mask;
        return true;
    }
    if (dash) {
        uint32_t a, b;
        if (!parse_v4(s, (size_t)(dash - s), &a)) return false;
        if (!parse_v4(dash + 1, len - (size_t)(dash + 1 - s), &b)) return false;
        if (a > b) return false;
        out->lo = a;
        out->hi = b;
        return true;
    }
    uint32_t ip;
    if (!parse_v4(s, len, &ip)) return false;
    out->lo = out->hi = ip;
    return true;
}

/* ---- building ------------------------------------------------------------------------ */

ml_filter_rules_t *ml_filter_rules_new(void) {
    return calloc(1, sizeof(ml_filter_rules_t));
}

void ml_filter_rules_free(ml_filter_rules_t *r) {
    if (!r) return;
    for (size_t i = 0; i < r->n; i++) {
        free(r->rules[i].src);
        free(r->rules[i].dst);
    }
    free(r->rules);
    free(r);
}

static bool grow(void **arr, size_t *cap, size_t need, size_t elem) {
    if (need <= *cap) return true;
    size_t ncap = *cap ? *cap * 2 : 4;
    while (ncap < need) ncap *= 2;
    void *p = realloc(*arr, ncap * elem);
    if (!p) return false;
    *arr = p;
    *cap = ncap;
    return true;
}

bool ml_filter_rule_begin(ml_filter_rules_t *r) {
    if (!r || r->failed) return false;
    if (!grow((void **)&r->rules, &r->cap, r->n + 1, sizeof(rule_t))) {
        r->failed = true;
        return false;
    }
    memset(&r->rules[r->n], 0, sizeof(rule_t));
    r->n++;
    return true;
}

static rule_t *cur(ml_filter_rules_t *r) {
    return (r && !r->failed && r->n > 0) ? &r->rules[r->n - 1] : NULL;
}

bool ml_filter_rule_add_src(ml_filter_rules_t *r, const char *s) {
    rule_t *ru = cur(r);
    v4range_t range;
    if (!ru || !parse_range(s, &range)) return false;
    if (!grow((void **)&ru->src, &ru->capsrc, ru->nsrc + 1, sizeof(v4range_t))) {
        r->failed = true;
        return false;
    }
    ru->src[ru->nsrc++] = range;
    return true;
}

bool ml_filter_rule_add_dst(ml_filter_rules_t *r, const char *ip, long first, long last) {
    rule_t *ru = cur(r);
    v4range_t range;
    if (!ru || !parse_range(ip, &range)) return false;
    if (first < 0 || last > 65535 || first > last) return false;
    if (!grow((void **)&ru->dst, &ru->capdst, ru->ndst + 1, sizeof(dst_t))) {
        r->failed = true;
        return false;
    }
    ru->dst[ru->ndst].ip = range;
    ru->dst[ru->ndst].first = (uint16_t)first;
    ru->dst[ru->ndst].last = (uint16_t)last;
    ru->ndst++;
    return true;
}

void ml_filter_rule_add_proto(ml_filter_rules_t *r, long proto) {
    rule_t *ru = cur(r);
    if (!ru) return;
    ru->proto_listed = true;   /* an IPProto of only unknown values matches nothing */
    if (proto < 0 || proto > 255) return;
    ru->proto[proto >> 5] |= 1u << (proto & 31);
}

size_t ml_filter_rules_count(const ml_filter_rules_t *r) {
    return r ? r->n : 0;
}

bool ml_filter_rules_failed(const ml_filter_rules_t *r) {
    return !r || r->failed;
}

/* ---- the filter ---------------------------------------------------------------------- */

ml_filter_rules_t *ml_filter_put(ml_filter_t *f, const char *key, ml_filter_rules_t *rules) {
    f->have_filter = true;
    /* A key too long to store whole is never stored, so it adds nothing and has nothing to
     * delete. (Truncated, two keys could share a slot, or a delete could miss.) */
    if (!key || strlen(key) >= ML_FILTER_KEY_LEN) return rules;
    int free_slot = -1;
    for (int i = 0; i < ML_FILTER_MAX_SETS; i++) {
        if (f->sets[i].key[0] == '\0') {
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if (strcmp(f->sets[i].key, key) == 0) {
            ml_filter_rules_t *old = f->sets[i].rules;
            f->sets[i].rules = rules;
            if (!rules) f->sets[i].key[0] = '\0';
            return old;
        }
    }
    if (!rules) return NULL;
    if (free_slot < 0) return rules;   /* no room: the set is not used (narrows access) */
    memcpy(f->sets[free_slot].key, key, strlen(key) + 1);
    f->sets[free_slot].rules = rules;
    return NULL;
}

void ml_filter_clear(ml_filter_t *f, ml_filter_rules_t **out) {
    for (int i = 0; i < ML_FILTER_MAX_SETS; i++) {
        out[i] = f->sets[i].rules;
        f->sets[i].rules = NULL;
        f->sets[i].key[0] = '\0';
    }
    f->have_filter = true;
}

static bool in_range(const v4range_t *r, uint32_t ip) {
    return ip >= r->lo && ip <= r->hi;
}

static bool rule_matches(const rule_t *ru, uint8_t proto, uint32_t src, uint32_t dst,
                         uint16_t dport, bool use_ports) {
    if (ru->proto_listed) {
        if (!(ru->proto[proto >> 5] & (1u << (proto & 31)))) return false;
    } else if (proto != 1 && proto != 6 && proto != 17) {
        return false;
    }
    bool src_ok = false;
    for (size_t i = 0; i < ru->nsrc && !src_ok; i++) src_ok = in_range(&ru->src[i], src);
    if (!src_ok) return false;
    for (size_t i = 0; i < ru->ndst; i++) {
        if (!in_range(&ru->dst[i].ip, dst)) continue;
        if (use_ports) {
            if (dport >= ru->dst[i].first && dport <= ru->dst[i].last) return true;
        } else if (proto == 1) {
            return true;   /* ICMP: the addresses decide */
        } else if (ru->dst[i].first == 0 && ru->dst[i].last == 65535) {
            return true;   /* other protocols: only a rule open on every port allows them */
        }
    }
    return false;
}

static bool any_rule(const ml_filter_t *f, uint8_t proto, uint32_t src, uint32_t dst,
                     uint16_t dport, bool use_ports) {
    for (int s = 0; s < ML_FILTER_MAX_SETS; s++) {
        const ml_filter_rules_t *r = f->sets[s].rules;
        if (!r) continue;
        for (size_t i = 0; i < r->n; i++) {
            if (rule_matches(&r->rules[i], proto, src, dst, dport, use_ports)) return true;
        }
    }
    return false;
}

static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

#define PROTO_ICMP 1
#define PROTO_TCP  6
#define PROTO_UDP  17

bool ml_filter_in4(ml_filter_t *f, const uint8_t *pkt, size_t n) {
    if (!f->have_filter) return true;
    if (!pkt || n < 20 || (pkt[0] >> 4) != 4) return false;
    size_t ihl = (size_t)(pkt[0] & 0x0F) * 4;
    size_t tot = rd16(pkt + 2);
    if (ihl < 20 || tot < ihl || n < ihl) return false;
    if (n > tot) n = tot;   /* bytes past the datagram are not part of it */
    uint8_t proto = pkt[9];
    uint32_t src = rd32(pkt + 12);
    uint32_t dst = rd32(pkt + 16);
    uint16_t frag_off = (uint16_t)(rd16(pkt + 6) & 0x1FFF);
    bool more_frags = rd16(pkt + 6) & 0x2000;
    /* A TCP fragment at offset 8 could rewrite the flags of the first one (RFC 1858). */
    if (frag_off == 1 && proto == PROTO_TCP) return false;
    if (frag_off != 0) return true;   /* not the first fragment: the first one was checked */
    const uint8_t *l4 = pkt + ihl;
    size_t l4n = n - ihl;
    /* A first fragment must hold the whole transport header the decision reads. */
    if (more_frags && ((proto == PROTO_TCP && l4n < 20) || (proto == PROTO_UDP && l4n < 8))) return false;

    switch (proto) {
    case PROTO_TCP: {
        if (l4n < 14) return false;
        uint8_t flags = l4[13];
        bool syn = flags & 0x02, ack = flags & 0x10;
        if (!syn || ack) return true;   /* an existing connection; the stack resets strays */
        return any_rule(f, proto, src, dst, rd16(l4 + 2), true);
    }
    case PROTO_UDP: {
        if (l4n < 4) return false;
        uint16_t sport = rd16(l4), dport = rd16(l4 + 2);
        if (any_rule(f, proto, src, dst, dport, true)) return true;
        for (int i = 0; i < ML_FILTER_UDP_FLOWS; i++) {
            const ml_filter_flow_t *fl = &f->flows[i];
            if (fl->used && fl->peer_ip == src && fl->peer_port == sport &&
                fl->local_port == dport) return true;
        }
        return false;
    }
    case PROTO_ICMP: {
        if (l4n < 1) return false;
        uint8_t type = l4[0];
        /* Echo reply, destination unreachable, time exceeded, parameter problem: replies and
         * errors for traffic the device sent. */
        if (type == 0 || type == 3 || type == 11 || type == 12) return true;
        return any_rule(f, proto, src, dst, 0, false);
    }
    default:
        return any_rule(f, proto, src, dst, 0, false);
    }
}

void ml_filter_out4(ml_filter_t *f, const uint8_t *pkt, size_t n, uint32_t now_ms) {
    if (!pkt || n < 20 || (pkt[0] >> 4) != 4 || pkt[9] != PROTO_UDP) return;
    size_t ihl = (size_t)(pkt[0] & 0x0F) * 4;
    if (ihl < 20 || n < ihl + 4) return;
    if ((rd16(pkt + 6) & 0x1FFF) != 0) return;
    uint32_t peer = rd32(pkt + 16);
    uint16_t lport = rd16(pkt + ihl), pport = rd16(pkt + ihl + 2);
    /* An existing flow is refreshed; else the first free slot; else the least recently used. */
    int slot = -1, free_slot = -1;
    uint32_t max_age = 0;
    for (int i = 0; i < ML_FILTER_UDP_FLOWS; i++) {
        ml_filter_flow_t *fl = &f->flows[i];
        if (!fl->used) {
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if (fl->peer_ip == peer && fl->peer_port == pport && fl->local_port == lport) {
            fl->last_ms = now_ms;
            return;
        }
        uint32_t age = now_ms - fl->last_ms;
        if (slot < 0 || age > max_age) {
            max_age = age;
            slot = i;
        }
    }
    if (free_slot >= 0) slot = free_slot;
    ml_filter_flow_t *fl = &f->flows[slot];
    fl->used = true;
    fl->peer_ip = peer;
    fl->peer_port = pport;
    fl->local_port = lport;
    fl->last_ms = now_ms;
}

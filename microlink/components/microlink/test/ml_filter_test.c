/*
 * Host test for the tailnet packet filter (src/ml_filter.c). Build and run from
 * microlink/components/microlink:
 *
 *   cc -std=c11 -Wall -Wextra -Werror -Iinclude test/ml_filter_test.c src/ml_filter.c \
 *     -o /tmp/mlf && /tmp/mlf
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ml_filter.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

/* A 40-byte IPv4 packet: 20-byte header, then the transport header. */
static size_t pkt(uint8_t *b, uint8_t proto, const char *src, const char *dst,
                  uint16_t sport, uint16_t dport, uint8_t tcp_flags, uint16_t frag) {
    unsigned a[4], d[4];
    sscanf(src, "%u.%u.%u.%u", &a[0], &a[1], &a[2], &a[3]);
    sscanf(dst, "%u.%u.%u.%u", &d[0], &d[1], &d[2], &d[3]);
    memset(b, 0, 40);
    b[0] = 0x45;
    b[3] = 40;   /* total length */
    b[6] = (uint8_t)(frag >> 8);
    b[7] = (uint8_t)frag;
    b[9] = proto;
    for (int i = 0; i < 4; i++) { b[12 + i] = (uint8_t)a[i]; b[16 + i] = (uint8_t)d[i]; }
    b[20] = (uint8_t)(sport >> 8); b[21] = (uint8_t)sport;
    b[22] = (uint8_t)(dport >> 8); b[23] = (uint8_t)dport;
    if (proto == 1) b[20] = (uint8_t)sport;   /* ICMP type */
    b[33] = tcp_flags;
    return 40;
}

#define SYN 0x02
#define ACK 0x10
#define ME  "100.64.0.1"

int main(void) {
    static ml_filter_t f;   /* zeroed */
    uint8_t b[40];

    /* No filter yet: everything passes, as before. */
    CHECK(ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.9", ME, 1000, 22, SYN, 0)));

    /* base: 100.64.0.2 may reach TCP 80 and 6053; 100.64.0.0/24 may ping; nothing else. */
    ml_filter_rules_t *r = ml_filter_rules_new();
    CHECK(ml_filter_rule_begin(r));
    CHECK(ml_filter_rule_add_src(r, "100.64.0.2"));
    CHECK(!ml_filter_rule_add_src(r, "fd7a:115c:a1e0::2"));   /* IPv6 ignored */
    CHECK(!ml_filter_rule_add_src(r, "cap:foo"));
    CHECK(ml_filter_rule_add_dst(r, "*", 80, 80));
    CHECK(ml_filter_rule_add_dst(r, ME, 6053, 6053));
    CHECK(ml_filter_rule_begin(r));
    CHECK(ml_filter_rule_add_src(r, "100.64.0.0/24"));
    CHECK(ml_filter_rule_add_dst(r, "*", 0, 65535));
    ml_filter_rule_add_proto(r, 1);
    CHECK(ml_filter_rules_count(r) == 2);
    CHECK(ml_filter_put(&f, "base", r) == NULL);

    CHECK(ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.2", ME, 1000, 80, SYN, 0)));
    CHECK(ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.2", ME, 1000, 6053, SYN, 0)));
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.2", ME, 1000, 22, SYN, 0)));
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.3", ME, 1000, 80, SYN, 0)));
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.2", "100.64.0.7", 1000, 6053, SYN, 0)));
    /* existing TCP connections and SYN-ACKs pass */
    CHECK(ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.3", ME, 1000, 22, ACK, 0)));
    CHECK(ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.3", ME, 443, 5000, SYN | ACK, 0)));
    /* ICMP: echo request needs a rule with proto 1; replies and errors pass */
    CHECK(ml_filter_in4(&f, b, pkt(b, 1, "100.64.0.5", ME, 8, 0, 0, 0)));
    CHECK(!ml_filter_in4(&f, b, pkt(b, 1, "100.64.1.5", ME, 8, 0, 0, 0)));
    CHECK(ml_filter_in4(&f, b, pkt(b, 1, "100.64.1.5", ME, 0, 0, 0, 0)));
    /* the ICMP-only rule does not open TCP */
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.5", ME, 1000, 22, SYN, 0)));
    /* UDP: no rule, but a reply to a flow the device started passes */
    CHECK(!ml_filter_in4(&f, b, pkt(b, 17, "100.64.0.9", ME, 53, 40000, 0, 0)));
    ml_filter_out4(&f, b, pkt(b, 17, ME, "100.64.0.9", 40000, 53, 0, 0), 1000);
    CHECK(ml_filter_in4(&f, b, pkt(b, 17, "100.64.0.9", ME, 53, 40000, 0, 0)));
    CHECK(!ml_filter_in4(&f, b, pkt(b, 17, "100.64.0.9", ME, 54, 40000, 0, 0)));
    /* other protocols need a rule naming them */
    CHECK(!ml_filter_in4(&f, b, pkt(b, 47, "100.64.0.2", ME, 0, 0, 0, 0)));
    /* non-first fragments pass; a short or non-IPv4 packet does not */
    CHECK(ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.9", ME, 1000, 22, SYN, 0x0010)));
    CHECK(!ml_filter_in4(&f, b, 10));
    b[0] = 0x65;
    CHECK(!ml_filter_in4(&f, b, 40));

    /* bytes past the total length are not read: a first fragment cut to 28 bytes, with an
     * ACK flag in the bytes after it, is dropped as too short to judge */
    pkt(b, 6, "100.64.0.9", ME, 1000, 22, ACK, 0x2000);
    b[3] = 28;
    CHECK(!ml_filter_in4(&f, b, 40));
    /* a first TCP fragment with 14 bytes (flags readable, header incomplete): dropped */
    pkt(b, 6, "100.64.0.9", ME, 1000, 22, ACK, 0x2000);
    b[3] = 34;
    CHECK(!ml_filter_in4(&f, b, 40));
    /* a first UDP fragment shorter than its 8-byte header, from a tracked flow: dropped */
    pkt(b, 17, "100.64.0.9", ME, 53, 40000, 0, 0x2000);
    b[3] = 24;
    CHECK(!ml_filter_in4(&f, b, 40));
    /* an unfragmented packet cut before its flags, ACK set in the bytes after it: dropped */
    pkt(b, 6, "100.64.0.9", ME, 1000, 22, ACK, 0);
    b[3] = 33;
    CHECK(!ml_filter_in4(&f, b, 40));
    /* a TCP fragment at offset 8 is dropped; a UDP one passes as any later fragment */
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.9", ME, 1000, 22, 0, 1)));
    CHECK(ml_filter_in4(&f, b, pkt(b, 17, "100.64.0.9", ME, 1000, 22, 0, 1)));
    /* a first fragment with the whole TCP header is judged by the rules */
    CHECK(ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.2", ME, 1000, 80, SYN, 0x2000)));
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.2", ME, 1000, 22, SYN, 0x2000)));
    /* a first UDP fragment with its 8-byte header is judged by the rules and flows */
    CHECK(!ml_filter_in4(&f, b, pkt(b, 17, "100.64.0.9", ME, 54, 40000, 0, 0x2000)));
    CHECK(ml_filter_in4(&f, b, pkt(b, 17, "100.64.0.9", ME, 53, 40000, 0, 0x2000)));

    /* a named set adds access; null removes it */
    ml_filter_rules_t *r2 = ml_filter_rules_new();
    CHECK(ml_filter_rule_begin(r2));
    CHECK(ml_filter_rule_add_src(r2, "100.64.0.10-100.64.0.20"));
    CHECK(ml_filter_rule_add_dst(r2, "100.64.0.0/10", 22, 23));
    CHECK(ml_filter_put(&f, "ssh", r2) == NULL);
    CHECK(ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.15", ME, 1000, 22, SYN, 0)));
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.21", ME, 1000, 22, SYN, 0)));
    ml_filter_rules_free(ml_filter_put(&f, "ssh", NULL));
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.15", ME, 1000, 22, SYN, 0)));

    /* IPProto with only unknown values matches nothing; rejects bad input */
    ml_filter_rules_t *r3 = ml_filter_rules_new();
    CHECK(ml_filter_rule_begin(r3));
    CHECK(ml_filter_rule_add_src(r3, "*"));
    CHECK(ml_filter_rule_add_dst(r3, "*", 0, 65535));
    ml_filter_rule_add_proto(r3, -1);
    CHECK(!ml_filter_rule_add_src(r3, "300.1.1.1"));
    CHECK(!ml_filter_rule_add_src(r3, "1.2.3"));
    CHECK(!ml_filter_rule_add_src(r3, "1.2.3.4/33"));
    CHECK(!ml_filter_rule_add_src(r3, "1.2.3.9-1.2.3.4"));
    CHECK(!ml_filter_rule_add_dst(r3, "*", 10, 5));
    CHECK(ml_filter_put(&f, "odd", r3) == NULL);
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.99", ME, 1000, 9, SYN, 0)));

    /* a key too long to store is never stored: no stale copies, nothing to delete */
    const char *longkey = "0123456789012345678901234567890123456789-long";
    for (int i = 0; i < 3; i++) {
        ml_filter_rules_t *rl = ml_filter_rules_new();
        CHECK(ml_filter_rule_begin(rl));
        CHECK(ml_filter_rule_add_src(rl, "*"));
        CHECK(ml_filter_rule_add_dst(rl, "*", 0, 65535));
        CHECK(ml_filter_put(&f, longkey, rl) == rl);   /* handed back to the caller */
        ml_filter_rules_free(rl);
    }
    CHECK(ml_filter_put(&f, longkey, NULL) == NULL);
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.99", ME, 1000, 9, SYN, 0)));

    /* other protocols: only a rule open on every port allows them */
    ml_filter_rules_t *r4 = ml_filter_rules_new();
    CHECK(ml_filter_rule_begin(r4));
    CHECK(ml_filter_rule_add_src(r4, "100.64.0.30"));
    CHECK(ml_filter_rule_add_dst(r4, "*", 1000, 2000));
    ml_filter_rule_add_proto(r4, 47);
    CHECK(ml_filter_rule_begin(r4));
    CHECK(ml_filter_rule_add_src(r4, "100.64.0.31"));
    CHECK(ml_filter_rule_add_dst(r4, "*", 0, 65535));
    ml_filter_rule_add_proto(r4, 47);
    CHECK(ml_filter_put(&f, "gre", r4) == NULL);
    CHECK(!ml_filter_in4(&f, b, pkt(b, 47, "100.64.0.30", ME, 0, 0, 0, 0)));
    CHECK(ml_filter_in4(&f, b, pkt(b, 47, "100.64.0.31", ME, 0, 0, 0, 0)));

    /* clear: an empty filter allows no new connections */
    ml_filter_rules_t *old[ML_FILTER_MAX_SETS];
    ml_filter_clear(&f, old);
    for (int i = 0; i < ML_FILTER_MAX_SETS; i++) ml_filter_rules_free(old[i]);
    CHECK(!ml_filter_in4(&f, b, pkt(b, 6, "100.64.0.2", ME, 1000, 80, SYN, 0)));

    /* the UDP flow table wraps without losing the newest flow */
    for (uint16_t i = 0; i < ML_FILTER_UDP_FLOWS + 5; i++) {
        ml_filter_out4(&f, b, pkt(b, 17, ME, "100.64.0.9", (uint16_t)(30000 + i), 53, 0, 0), 2000u + i);
    }
    CHECK(ml_filter_in4(&f, b, pkt(b, 17, "100.64.0.9", ME, 53, (uint16_t)(30000 + ML_FILTER_UDP_FLOWS + 4), 0, 0)));
    CHECK(!ml_filter_in4(&f, b, pkt(b, 17, "100.64.0.9", ME, 53, 30000, 0, 0)));

    if (fails) { printf("%d failed\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}

/*
 * esphome-tailcat: the tailnet's packet filter (its ACLs), enforced on inbound tunnel traffic.
 *
 * The control server sends each node the rules for traffic TO it, in MapResponse.PacketFilter
 * (the "base" set) and MapResponse.PacketFilters (named sets, "*": null clears them all).
 * Without this, any peer in the netmap could reach every port on the device, including a peer
 * the ACLs only let the device reach.
 *
 * Inbound IPv4 from a tailnet peer is checked the way Tailscale's wgengine/filter does it:
 * a new TCP connection (SYN without ACK), a UDP datagram, an ICMP echo request or any other
 * protocol must match a rule. TCP packets of existing connections, UDP replies to flows the
 * device started, ICMP replies and errors, and non-first fragments pass. On the device, nothing
 * new gets in until the first filter arrives (ml_filter_glue.c). Only IPv4 is filtered: tailnet peers get no
 * IPv6 tunnel address here, so their IPv6 is already dropped. Tailcat clients have their own
 * allow list and are not filtered.
 *
 * The rule and matching code is pure C and is also built into test/ml_filter_test.c.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One set of rules, built with the functions below, then handed to the filter. */
typedef struct ml_filter_rules ml_filter_rules_t;

ml_filter_rules_t *ml_filter_rules_new(void);
void ml_filter_rules_free(ml_filter_rules_t *r);
/* Start a new rule. Later add_* calls go to it. False on out of memory. */
bool ml_filter_rule_begin(ml_filter_rules_t *r);
/* A SrcIPs entry: "*", "a.b.c.d", "a.b.c.d/n" or "a.b.c.d-e.f.g.h". IPv6, "cap:" and anything
 * else is ignored (it can only narrow the rule). False if ignored or out of memory. */
bool ml_filter_rule_add_src(ml_filter_rules_t *r, const char *s);
/* A DstPorts entry: its IP in the same forms, and its port range. */
bool ml_filter_rule_add_dst(ml_filter_rules_t *r, const char *ip, long first, long last);
/* An IPProto entry. Values outside 0..255 are ignored. A rule with no IPProto entries at all
 * matches TCP, UDP and ICMP. */
void ml_filter_rule_add_proto(ml_filter_rules_t *r, long proto);
size_t ml_filter_rules_count(const ml_filter_rules_t *r);
/* True if building ran out of memory: the set must not be used. */
bool ml_filter_rules_failed(const ml_filter_rules_t *r);

/* Filter state: the named rule sets and the outbound UDP flows. Zero-initialise. */
#define ML_FILTER_MAX_SETS   16
#define ML_FILTER_KEY_LEN    40
#define ML_FILTER_UDP_FLOWS  64

typedef struct {
    char key[ML_FILTER_KEY_LEN];
    ml_filter_rules_t *rules;
} ml_filter_set_t;

typedef struct {
    uint32_t peer_ip;       /* host byte order */
    uint16_t peer_port;
    uint16_t local_port;
    uint32_t last_ms;
    bool used;
} ml_filter_flow_t;

typedef struct {
    bool have_filter;       /* false: everything passes (the glue sets it at start) */
    ml_filter_set_t sets[ML_FILTER_MAX_SETS];
    ml_filter_flow_t flows[ML_FILTER_UDP_FLOWS];
} ml_filter_t;

/* Replace the set named key with rules (NULL removes it). Takes ownership of rules. Returns
 * what the caller must free with ml_filter_rules_free (the old set, or rules itself if there
 * was no room). Marks the filter as received. */
ml_filter_rules_t *ml_filter_put(ml_filter_t *f, const char *key, ml_filter_rules_t *rules);
/* Remove every set. Stores the removed sets in out[] (ML_FILTER_MAX_SETS entries) for the
 * caller to free. */
void ml_filter_clear(ml_filter_t *f, ml_filter_rules_t **out);

/* pkt: the start of an IPv4 packet, n: the bytes of it available (the IP header and at least
 * the first 14 bytes after it are enough). */
bool ml_filter_in4(ml_filter_t *f, const uint8_t *pkt, size_t n);
/* Note an outbound IPv4 packet, so replies to UDP flows the device starts pass. */
void ml_filter_out4(ml_filter_t *f, const uint8_t *pkt, size_t n, uint32_t now_ms);

#ifdef __cplusplus
}
#endif

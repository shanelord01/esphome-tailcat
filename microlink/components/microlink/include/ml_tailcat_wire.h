/*
 * Portions derived from Tailcat, Copyright (c) 2020 Tailscale Inc & contributors,
 * BSD-3-Clause (the licence text is in licenses/tailcat-LICENSE at the repository root).
 *
 * Tailcat wire formats (pure C, no ESP-IDF dependencies, testable on a host).
 *
 * Tailcat (https://github.com/tailscale/tailcat, BSD-3-Clause) runs WireGuard over
 * Tailscale's DERP relays and disco path discovery with no control plane. These helpers
 * implement the parts of its wire format a server needs, as of Tailcat v0.8.0
 * (commit b9491c13c639). Tailcat promises no wire-format stability: re-check wire.go,
 * disco.go and tailcat.go (tcAddrForKey, ConnInfo.Addr) before moving to a newer version.
 */
#ifndef ML_TAILCAT_WIRE_H
#define ML_TAILCAT_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ML_TC_KEY_LEN 32
#define ML_TC_PSK_LEN 32

/* Meow messages (disco.go): raw DERP packets, not disco-framed.
 * "meow" + type 0x01 + client node key (32) + client disco key (32): ping, client to server.
 *   Newer clients append 8 random bytes, the same in every ping of one client process.
 * "meow" + type 0x02: "meowed", the server's acknowledgement. */
#define ML_TC_MEOW_PING_LEN (4 + 1 + 32 + 32)
#define ML_TC_MEOW_INSTANCE_LEN 8
#define ML_TC_MEOWED_LEN    5

/* One embedded DERP node. Strings must be non-empty where noted. */
typedef struct {
    const char *host;    /* required: DERP host name (TLS SNI and certificate name) */
    const char *ipv4;    /* optional: dotted quad, NULL or "" to omit */
    const char *ipv6;    /* optional, NULL or "" to omit */
    uint16_t derp_port;  /* 0 = default 443, omitted */
    uint16_t stun_port;  /* 0 = default 3478, omitted */
} ml_tc_derp_node_t;

typedef struct {
    uint8_t server_public[ML_TC_KEY_LEN];  /* WireGuard (node) public key */
    uint8_t disco_public[ML_TC_KEY_LEN];   /* path-discovery public key */
    const uint8_t *psk;                    /* 32-byte pre-shared key, or NULL for none */
    /* Either an embedded region (node != NULL, region_id ignored on the wire) or a
     * region ID of https://tailcat.dev/derpmap.json (node == NULL, region_id > 0). */
    const ml_tc_derp_node_t *node;
    int64_t region_id;
} ml_tc_conn_info_t;

/* Writes the "tc..." address into out (NUL-terminated). Returns its length, or 0 if
 * out_len is too small or the input is invalid. 512 bytes is enough for one embedded
 * node with short host names. */
size_t ml_tc_encode_address(const ml_tc_conn_info_t *ci, char *out, size_t out_len);

/* Tunnel IPv6 address of a node key (tcAddrForKey): fd7a:115c:a1e0::/48 followed by the
 * first 10 bytes of the key. */
void ml_tc_addr_for_key(const uint8_t key[ML_TC_KEY_LEN], uint8_t out[16]);

/* True if pkt starts with the meow magic (a Tailcat control packet, never WireGuard). */
bool ml_tc_is_meow(const uint8_t *pkt, size_t len);

/* Parses a meow ping. On success copies the client's node and disco keys and returns
 * true. Rejects short packets, other types and an all-zero disco key (as ParseMeowPing). */
bool ml_tc_parse_meow_ping(const uint8_t *pkt, size_t len,
                           uint8_t node_key[ML_TC_KEY_LEN], uint8_t disco_key[ML_TC_KEY_LEN]);

/* The instance ID of a meow ping that ml_tc_parse_meow_ping accepted, all zero if it has none
 * (a client older than Tailcat v0.9.0). */
void ml_tc_parse_meow_instance(const uint8_t *pkt, size_t len, uint8_t out[ML_TC_MEOW_INSTANCE_LEN]);

/* Writes the 5-byte meowed packet. */
void ml_tc_encode_meowed(uint8_t out[ML_TC_MEOWED_LEN]);

/* True if ip:port (host byte order) is one of the n entries of a CallMeMaybe, each a 16-byte
 * address (IPv4 as ::ffff:a.b.c.d) and a big-endian port. */
bool ml_tc_cmm_offers(const uint8_t *entries, int n, uint32_t ip, uint16_t port);

/* Constant-time comparison of two 32-byte keys. */
bool ml_tc_key_equal(const uint8_t a[ML_TC_KEY_LEN], const uint8_t b[ML_TC_KEY_LEN]);

/* Parses a 64-character hex key, or "nodekey:" followed by 64 hex characters (the form
 * `tailcat genkey --client` prints). Returns true on success. */
bool ml_tc_parse_hex_key(const char *s, uint8_t out[ML_TC_KEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* ML_TAILCAT_WIRE_H */

/*
 * Portions derived from Tailcat, Copyright (c) 2020 Tailscale Inc & contributors,
 * BSD-3-Clause (the licence text is in licenses/tailcat-LICENSE at the repository root).
 *
 * Host test for src/ml_tailcat_wire.c. Run from microlink/components/microlink:
 *   cc -std=c11 -Wall -Wextra -Werror -Iinclude test/tailcat_wire_test.c src/ml_tailcat_wire.c -o /tmp/tcw && /tmp/tcw
 *
 * The expected addresses were made by Tailcat v0.8.0's own Go encoder (ConnInfo.Addr) with the
 * same inputs: keys 01..20, 41..60 and PSK 81..a0 (bytes counting up), and the San Francisco
 * relay of https://tailcat.dev/derpmap.json embedded (or referenced by region ID 302).
 */
#include "ml_tailcat_wire.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
            failures++;                                                          \
        }                                                                        \
    } while (0)

static void seq(uint8_t *b, uint8_t start) {
    for (int i = 0; i < 32; i++) b[i] = (uint8_t)(start + i);
}

int main(void) {
    uint8_t psk[32];
    ml_tc_conn_info_t ci = { 0 };
    seq(ci.server_public, 0x01);
    seq(ci.disco_public, 0x41);
    seq(psk, 0x81);
    ci.psk = psk;

    const ml_tc_derp_node_t sfo = { .host = "tc302a.ipn.dev", .ipv4 = "208.111.39.38" };
    ci.node = &sfo;
    char out[512];
    size_t n = ml_tc_encode_address(&ci, out, sizeof(out));
    const char *want_embedded =
        "tcpGFwWCABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIGFrWCBBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZ"
        "WltcXV5fYGFxWCCBgoOEhYaHiImKi4yNjo-QkZKTlJWWl5iZmpucnZ6foGFygaFhToGiYWhudGMzMDJhLmlwbi5k"
        "ZXZhNG0yMDguMTExLjM5LjM4";
    CHECK(n == strlen(want_embedded));
    CHECK(strcmp(out, want_embedded) == 0);

    ci.node = NULL;
    ci.region_id = 302;
    n = ml_tc_encode_address(&ci, out, sizeof(out));
    const char *want_region =
        "tcpGFwWCABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIGFrWCBBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZ"
        "WltcXV5fYGFxWCCBgoOEhYaHiImKi4yNjo-QkZKTlJWWl5iZmpucnZ6foGFpGQEu";
    CHECK(n == strlen(want_region));
    CHECK(strcmp(out, want_region) == 0);

    /* A meow ping's instance ID: there only when all 8 bytes are. */
    uint8_t meow[ML_TC_MEOW_PING_LEN + ML_TC_MEOW_INSTANCE_LEN + 3] = { 0 }, node[32], disco[32];
    uint8_t id[ML_TC_MEOW_INSTANCE_LEN];
    const uint8_t no_id[ML_TC_MEOW_INSTANCE_LEN] = { 0 };
    memcpy(meow, "meow\x01", 5);
    seq(meow + 5, 0x01);
    seq(meow + 37, 0x41);
    for (int i = 0; i < ML_TC_MEOW_INSTANCE_LEN; i++) meow[ML_TC_MEOW_PING_LEN + i] = (uint8_t)(0xa0 + i);
    CHECK(ml_tc_parse_meow_ping(meow, ML_TC_MEOW_PING_LEN + ML_TC_MEOW_INSTANCE_LEN, node, disco));
    ml_tc_parse_meow_instance(meow, ML_TC_MEOW_PING_LEN + ML_TC_MEOW_INSTANCE_LEN, id);
    CHECK(memcmp(id, meow + ML_TC_MEOW_PING_LEN, sizeof(id)) == 0);
    ml_tc_parse_meow_instance(meow, sizeof(meow), id);
    CHECK(memcmp(id, meow + ML_TC_MEOW_PING_LEN, sizeof(id)) == 0);
    ml_tc_parse_meow_instance(meow, ML_TC_MEOW_PING_LEN + ML_TC_MEOW_INSTANCE_LEN - 1, id);
    CHECK(memcmp(id, no_id, sizeof(id)) == 0);
    ml_tc_parse_meow_instance(meow, ML_TC_MEOW_PING_LEN, id);
    CHECK(memcmp(id, no_id, sizeof(id)) == 0);

    /* Too small an output buffer, a missing region and an empty host are refused. */
    CHECK(ml_tc_encode_address(&ci, out, 20) == 0);
    ci.region_id = 0;
    CHECK(ml_tc_encode_address(&ci, out, sizeof(out)) == 0);
    const ml_tc_derp_node_t empty = { .host = "" };
    ci.node = &empty;
    CHECK(ml_tc_encode_address(&ci, out, sizeof(out)) == 0);

    /* Exact output size: length + 1 for the NUL fits, length does not (and leaves "" behind). */
    ci.node = &sfo;
    size_t len = strlen(want_embedded);
    CHECK(ml_tc_encode_address(&ci, out, len + 1) == len);
    CHECK(strcmp(out, want_embedded) == 0);
    CHECK(ml_tc_encode_address(&ci, out, len) == 0);
    CHECK(out[0] == '\0');

    /* A host name too long for the CBOR buffer is refused, not truncated. */
    char longhost[400];
    memset(longhost, 'a', sizeof(longhost) - 1);
    longhost[sizeof(longhost) - 1] = '\0';
    const ml_tc_derp_node_t big = { .host = longhost };
    ci.node = &big;
    strcpy(out, "x");
    CHECK(ml_tc_encode_address(&ci, out, sizeof(out)) == 0);
    CHECK(out[0] == '\0');

    /* tcAddrForKey: fd7a:115c:a1e0: + the first 10 key bytes. */
    uint8_t a6[16];
    ml_tc_addr_for_key(ci.server_public, a6);
    const uint8_t want6[16] = { 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    CHECK(memcmp(a6, want6, 16) == 0);

    /* Meow ping parsing. */
    uint8_t ping[ML_TC_MEOW_PING_LEN];
    memcpy(ping, "meow", 4);
    ping[4] = 0x01;
    seq(ping + 5, 0x11);
    seq(ping + 37, 0x51);
    uint8_t nk[32], dk[32];
    CHECK(ml_tc_is_meow(ping, sizeof(ping)));
    CHECK(ml_tc_parse_meow_ping(ping, sizeof(ping), nk, dk));
    CHECK(nk[0] == 0x11 && nk[31] == 0x30 && dk[0] == 0x51 && dk[31] == 0x70);
    CHECK(!ml_tc_parse_meow_ping(ping, sizeof(ping) - 1, nk, dk));   /* short */
    ping[4] = 0x02;
    CHECK(!ml_tc_parse_meow_ping(ping, sizeof(ping), nk, dk));       /* meowed, not a ping */
    ping[4] = 0x01;
    memset(ping + 37, 0, 32);
    CHECK(!ml_tc_parse_meow_ping(ping, sizeof(ping), nk, dk));       /* zero disco key */
    CHECK(!ml_tc_is_meow((const uint8_t *)"meo", 3));
    CHECK(!ml_tc_is_meow((const uint8_t *)"\x01\x00\x00\x00", 4));   /* WireGuard initiation */

    uint8_t meowed[ML_TC_MEOWED_LEN];
    ml_tc_encode_meowed(meowed);
    CHECK(memcmp(meowed, "meow\x02", 5) == 0);

    /* Keys. */
    uint8_t k[32];
    CHECK(ml_tc_parse_hex_key("nodekey:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", k));
    CHECK(ml_tc_key_equal(k, ci.server_public));
    CHECK(ml_tc_parse_hex_key("0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20", k));
    CHECK(!ml_tc_parse_hex_key("nodekey:0102", k));
    CHECK(!ml_tc_parse_hex_key("zz02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", k));
    CHECK(!ml_tc_parse_hex_key(NULL, k));
    k[31] ^= 1;
    CHECK(!ml_tc_key_equal(k, ci.server_public));

    printf(failures ? "%d failure(s)\n" : "all passed\n", failures);
    return failures ? 1 : 0;
}

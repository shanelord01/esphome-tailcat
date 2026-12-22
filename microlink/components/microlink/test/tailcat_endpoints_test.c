/*
 * Host test: which addresses are kept for a peer that sends a CallMeMaybe. It compiles the code
 * itself, cut out of ml_wg_mgr.c and ml_tailcat.c, against the small stand-ins below.
 * Run from microlink/components/microlink:
 *   sed -n '/case DISCO_MSG_CALL_ME_MAYBE:/,/^        break;/p' src/ml_wg_mgr.c > /tmp/cmm_case.inc
 *   sed -n '/^bool ml_tailcat_accept_endpoints(/,/^}/p' src/ml_tailcat.c > /tmp/accept_endpoints.inc
 *   cc -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined -Iinclude -I/tmp test/tailcat_endpoints_test.c \
 *      src/ml_tailcat_wire.c -o /tmp/tet && /tmp/tet
 */
#include "ml_tailcat_wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ML_MAX_ENDPOINTS 8
#define DISCO_MSG_CALL_ME_MAYBE 0x03
#define ML_DIAG(...) do { if (0) printf(__VA_ARGS__); } while (0)
#define ESP_LOGD(tag, ...) ML_DIAG(__VA_ARGS__)
#define ESP_LOGW(tag, ...) ML_DIAG(__VA_ARGS__)

enum { ML_PEER_KIND_TAILNET, ML_PEER_KIND_TAILCAT };
typedef struct {
    uint8_t kind, public_key[32];
    char hostname[64];
    struct { uint32_t ip; uint16_t port; bool is_ipv6; uint64_t last_ping_ms; } endpoints[ML_MAX_ENDPOINTS];
    int endpoint_count;
} ml_peer_t;
typedef struct { ml_peer_t peers[2]; } microlink_t;
typedef struct { bool via_derp; uint8_t src_pubkey[32]; } ml_rx_packet_t;

static int failures, rounds, sender;
#define CHECK(cond) \
    do { if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static bool ml_at_socket_is_ready(void) { return false; }
static bool disco_has_udp_path(microlink_t *ml) { (void)ml; return true; }
static bool wg_endpoint_ip4_is_valid_underlay(uint32_t ip) { return (ip >> 24) != 127; }
static int find_peer_by_disco_key(microlink_t *ml, const uint8_t *k) { (void)ml; (void)k; return sender; }
static void disco_ping_round(microlink_t *ml, int i, bool force) { (void)ml; (void)i; (void)force; rounds++; }

#include "accept_endpoints.inc"

static void receive(microlink_t *ml, const ml_rx_packet_t *pkt, const uint8_t *plaintext, size_t plaintext_len) {
    const uint8_t *sender_disco_key = plaintext;
    switch (plaintext[0]) {
#include "cmm_case.inc"
    }
}

#define IP(a, b, c, d) (((uint32_t)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))
#define HOME IP(203, 0, 113, 7)
#define LAN  IP(192, 168, 1, 76)
#define XLAT IP(192, 0, 0, 2)
#define XLA6 IP(192, 0, 0, 6)

/* A phone's list: four IPv4 addresses on one port, then seven IPv6 (11 entries, 200 bytes). */
static size_t phone_list(uint8_t *b, uint16_t port) {
    const uint32_t v4[4] = { LAN, XLAT, XLA6, HOME };
    memset(b, 0, 2 + 11 * 18);
    b[0] = DISCO_MSG_CALL_ME_MAYBE;
    for (int i = 0; i < 11; i++) {
        uint8_t *e = b + 2 + i * 18;
        if (i < 4) {
            e[10] = e[11] = 0xff;
            for (int j = 0; j < 4; j++) e[12 + j] = (uint8_t)(v4[i] >> (24 - 8 * j));
        } else {
            e[0] = 0x20; e[1] = 0x01; e[15] = (uint8_t)i;
        }
        e[16] = (uint8_t)(port >> 8);
        e[17] = (uint8_t)port;
    }
    return 2 + 11 * 18;
}

/* The same addresses with the local IPv4 ones last, past the eighth entry. magicsock lists public
 * addresses first, with those of the last few minutes, so a long public part does this. */
static size_t unsorted_list(uint8_t *b, uint16_t port) {
    uint8_t s[2 + 11 * 18];
    phone_list(s, port);
    b[0] = DISCO_MSG_CALL_ME_MAYBE;
    b[1] = 0;
    memcpy(b + 2, s + 2 + 3 * 18, 8 * 18);
    memcpy(b + 2 + 8 * 18, s + 2, 3 * 18);
    return sizeof(s);
}

static bool has(const ml_peer_t *p, uint32_t ip, uint16_t port) {
    for (int i = 0; i < p->endpoint_count; i++) {
        if (p->endpoints[i].ip == ip && p->endpoints[i].port == port) return true;
    }
    return false;
}

static void set(ml_peer_t *p, uint32_t ip, uint16_t port) {
    int i = p->endpoint_count++;
    p->endpoints[i].ip = ip;
    p->endpoints[i].port = port;
}

int main(void) {
    microlink_t ml = { 0 };
    uint8_t msg[256];
    ml_peer_t *phone = &ml.peers[0], *tailnet = &ml.peers[1];
    phone->kind = ML_PEER_KIND_TAILCAT;
    memset(phone->public_key, 0x9e, 32);
    tailnet->kind = ML_PEER_KIND_TAILNET;
    ml_rx_packet_t relay = { .via_derp = true };
    memset(relay.src_pubkey, 0x9e, 32);

    /* The app opened six times, a new port each time and every list sent twice: the van must have
     * the port in use, and only that one. */
    const uint16_t ports[] = { 52722, 56370, 50001, 50002, 50003, 50004 };
    for (int i = 0; i < 6; i++) {
        size_t n = phone_list(msg, ports[i]);
        for (int again = 0; again < 2; again++) {
            rounds = 0;
            receive(&ml, &relay, msg, n);
            CHECK(rounds == 1);
            CHECK(phone->endpoint_count == 4);
            CHECK(has(phone, HOME, ports[i]) && has(phone, LAN, ports[i]));
            CHECK(has(phone, XLAT, ports[i]) && has(phone, XLA6, ports[i]));
        }
    }

    /* The same addresses in another order: nothing is dropped. */
    receive(&ml, &relay, msg, unsorted_list(msg, 50004));
    CHECK(phone->endpoint_count == 4);
    CHECK(has(phone, HOME, 50004) && has(phone, LAN, 50004));

    /* A new port with the local addresses last: every IPv4 address is found, on the new port only. */
    for (uint16_t port = 50005; port < 50009; port++) {
        receive(&ml, &relay, msg, unsorted_list(msg, port));
        CHECK(phone->endpoint_count == 4);
        CHECK(has(phone, HOME, port) && has(phone, LAN, port));
        CHECK(has(phone, XLAT, port) && has(phone, XLA6, port));
    }

    /* More usable addresses than the table holds: the first eight, whatever follows. */
    uint8_t *many = malloc(2 + 12 * 18);   /* exact size, so the sanitiser catches a read past the end */
    memset(many, 0, 2 + 12 * 18);
    many[0] = DISCO_MSG_CALL_ME_MAYBE;
    for (int i = 0; i < 12; i++) {
        uint8_t *e = many + 2 + i * 18;
        e[10] = e[11] = 0xff;
        e[12] = 198; e[13] = 51; e[14] = 100; e[15] = (uint8_t)(i + 1);
        e[17] = 99;
    }
    receive(&ml, &relay, many, 2 + 12 * 18);
    CHECK(phone->endpoint_count == ML_MAX_ENDPOINTS);
    CHECK(has(phone, IP(198, 51, 100, 1), 99) && has(phone, IP(198, 51, 100, 8), 99));
    CHECK(!has(phone, IP(198, 51, 100, 9), 99));
    free(many);

    /* A cut last entry is not read. */
    uint8_t *cut = malloc(2 + 2 * 18 - 1);
    phone_list(msg, 50004);
    memcpy(cut, msg, 2 + 2 * 18 - 1);
    receive(&ml, &relay, cut, 2 + 2 * 18 - 1);
    CHECK(phone->endpoint_count == 1 && has(phone, LAN, 50004));
    free(cut);
    receive(&ml, &relay, msg, phone_list(msg, 50004));
    CHECK(phone->endpoint_count == 4);

    /* A copy replayed over UDP, or relayed by another key, changes nothing and pings nothing. */
    ml_rx_packet_t direct = relay, other = relay;
    direct.via_derp = false;
    other.src_pubkey[0] ^= 1;
    size_t n = phone_list(msg, 52722);
    rounds = 0;
    receive(&ml, &direct, msg, n);
    receive(&ml, &other, msg, n);
    CHECK(rounds == 0);
    CHECK(phone->endpoint_count == 4 && has(phone, HOME, 50004));

    /* An empty list leaves no addresses. */
    receive(&ml, &relay, msg, 2);
    CHECK(phone->endpoint_count == 0);

    /* A tailnet peer's list is read to the eighth entry only, as before. */
    sender = 1;
    receive(&ml, &relay, msg, unsorted_list(msg, 52722));
    CHECK(tailnet->endpoint_count == 1 && has(tailnet, HOME, 52722));
    tailnet->endpoint_count = 0;
    sender = 0;
    n = phone_list(msg, 52722);

    /* A tailnet peer keeps every address it had, however the message came, and new ones are added
     * until the table is full. The phone's own list is not touched by it. */
    receive(&ml, &relay, msg, n);
    sender = 1;
    for (int i = 0; i < 3; i++) set(tailnet, IP(198, 51, 100, 1 + i), 41641);
    receive(&ml, &direct, msg, n);
    CHECK(tailnet->endpoint_count == 7);
    n = phone_list(msg, 56370);
    receive(&ml, &relay, msg, n);
    CHECK(tailnet->endpoint_count == ML_MAX_ENDPOINTS);
    for (int i = 0; i < 3; i++) CHECK(has(tailnet, IP(198, 51, 100, 1 + i), 41641));
    CHECK(has(tailnet, HOME, 52722));
    CHECK(phone->endpoint_count == 4 && has(phone, HOME, 52722));

    printf(failures ? "%d FAILED\n" : "all passed\n", failures);
    return failures != 0;
}

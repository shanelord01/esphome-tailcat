/*
 * esphome-tailcat: Tailcat state (src/ml_tailcat.c). Only ml_tailcat.c and the hooks in
 * ml_wg_mgr.c include this.
 */
#pragma once

#include "microlink_internal.h"

#define ML_TC_HOST_MAX    64
#define ML_TC_ADDRESS_MAX 512

/* Tailcat clients have no IPv4 address. microlink keys peers by an IPv4 "vpn_ip", so each
 * client gets an internal ID from 198.18.0.0/15 (benchmarking range, never routed), which
 * can never equal a tailnet address (100.64.0.0/10). The ID is never on the wire and never
 * an allowed IP: a Tailcat peer is IPv6 only (wireguardif_peer.ipv6_only). */
#define ML_TC_ID_BASE 0xC6120000u   /* 198.18.0.0 */
#define ML_TC_ID_MASK 0xFFFE0000u   /* /15 */

struct ml_tailcat {
    /* Identity, separate from the tailnet's and kept in the "microlink" NVS namespace (a
     * factory reset clears both): WireGuard node key, disco key, pre-shared key. Written in
     * ml_tailcat_init, read-only afterwards. */
    uint8_t wg_private[32];
    uint8_t wg_public[32];
    uint8_t disco_private[32];
    uint8_t disco_public[32];
    uint8_t psk[32];
    uint8_t ip6[16];                    /* our tunnel address, tcAddrForKey(wg_public) */
    char *address;                      /* the "tc..." address (PSRAM); secret, never logged */
    uint8_t (*allow)[32];               /* own copy of config.tailcat_allow */
    uint8_t allow_count;

    /* The relay: its own connection, queue, event group and tasks (see ml_relay_t). */
    char host[ML_TC_HOST_MAX];
    int port;
    ml_derp_conn_t conn;
    ml_relay_t relay;
    QueueHandle_t tx_queue;
    EventGroupHandle_t events;
    TaskHandle_t tx_task;
    TaskHandle_t rx_task;
    bool started;

    /* wg_mgr task only */
    uint32_t next_id;
    bool identity_ok;                   /* the WireGuard device took the Tailcat key */

    /* coord task only */
    bool requested;                     /* relay connect asked for (once) */
    bool printed;
    bool connected;                     /* relay up, as last reported */
    uint64_t last_note_preferred_ms;
    uint64_t last_restun_ms;            /* Tailcat alone only */
};

/* Hooks for ml_wg_mgr.c (wg_mgr task unless noted). */
bool ml_tailcat_client_allowed(const microlink_t *ml, const uint8_t key[32]);
uint32_t ml_tailcat_alloc_id(microlink_t *ml);
bool ml_tailcat_is_id(uint32_t vpn_ip);
/* Free peer slots for Tailcat clients that tailnet peers may not take. */
int ml_tailcat_reserved_slots(const microlink_t *ml);

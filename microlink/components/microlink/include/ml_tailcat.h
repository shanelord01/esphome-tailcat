/*
 * esphome-tailcat: Tailcat state (src/ml_tailcat.c). Only ml_tailcat.c and the hooks in
 * ml_wg_mgr.c and microlink.c include this.
 */
#pragma once

#include "microlink.h"
#include "microlink_internal.h"
#include "freertos/semphr.h"

#define ML_TC_HOST_MAX    64
#define ML_TC_ADDRESS_MAX 512

/* Tailcat clients have no IPv4 address. microlink keys peers by an IPv4 "vpn_ip", so each
 * client gets an internal ID from 198.18.0.0/15 (benchmarking range, never routed). A
 * tailnet with custom prefixes (Headscale) could use the same numbers, so every lookup by
 * vpn_ip filters on the peer kind. The ID is never on the wire and never an allowed IP: a
 * Tailcat peer is IPv6 only (wireguardif_peer.ipv6_only). */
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
    uint8_t (*allow)[32];               /* own copy of config.tailcat_allow */
    uint8_t allow_count;
    bool own_relay;                     /* config names the relay: no map, embedded address */
    uint16_t pinned_region;             /* config pins a map region (0 = pick once and keep) */

    /* Region and address. Written by init and the map task, read anywhere, under lock. */
    SemaphoreHandle_t lock;
    uint16_t region_id;                 /* 0: none yet, or own relay */
    char region_code[8];
    char host[ML_TC_HOST_MAX];          /* "" until a region is known */
    char ipv4[16];
    int port;
    char *address;                      /* the "tc..." address (PSRAM); secret, never logged */
    microlink_tailcat_region_state_t state;
    volatile uint32_t address_gen;      /* bumped when the address changes */

    /* The relay: its own connection, queue, event group and tasks (see ml_relay_t). */
    ml_derp_conn_t conn;
    ml_relay_t relay;
    QueueHandle_t tx_queue;
    EventGroupHandle_t events;
    int wake_fd;                        /* the relay task's eventfd (-1 = none yet) */
    char conn_host[ML_TC_HOST_MAX];     /* relay writer task only: host of the current dial */

    /* Map task (short-lived, at most one): fetch the map, check or pick the region. */
    volatile bool map_running;
    volatile bool req_repair;           /* set by microlink_tailcat_repair */
    volatile bool unreachable_due;      /* not connected for an hour (set by the tick) */

    /* wg_mgr task only */
    uint32_t next_id;
    bool identity_ok;                   /* the WireGuard device took the Tailcat key */

    uint64_t last_restun_ms;            /* coord task, Tailcat alone only */
    SemaphoreHandle_t keys_lock;        /* ml->peers[] key, kind and active (ml_relay_for_key) */

    /* relay writer task only (ml_tailcat_relay_tick) */
    bool connected;                     /* relay up, as last reported */
    uint32_t printed_gen;               /* address_gen last printed (0 = never) */
    uint64_t last_up_ms;                /* last time the relay was seen connected (or start) */
    uint64_t next_map_check_ms;
    uint64_t next_repair_try_ms;        /* a re-pair waiting on a running or failed map check */
    uint32_t region_gen;                /* address_gen the unreachable clock last restarted at */
    uint64_t last_note_preferred_ms;
    uint64_t next_redial_ms;            /* relay down: when to ask it to connect again (0 = not due) */
    uint32_t redial_wait_ms;            /* current wait between those asks */

};

void ml_tailcat_relay_tick(ml_relay_t *r);   /* Tailcat relay writer, each loop */

/* ml_tailcat_region.c */
esp_err_t ml_tc_region_init(microlink_t *ml);                  /* from ml_tailcat_init */
void ml_tc_region_tick(microlink_t *ml, uint64_t now, bool up); /* from ml_tailcat_relay_tick */

/* CallMeMaybe from peer idx, before its addresses are merged (wg_mgr task only). Its list names
 * every address the client has now, and each client start uses a new port, so a Tailcat client's
 * addresses that are not in it are dropped: otherwise two starts fill the ML_MAX_ENDPOINTS slots
 * and later starts stay on the relay. Tailnet peers are left alone (the control server also names
 * their addresses). False: ignore the message. */
bool ml_tailcat_accept_endpoints(microlink_t *ml, int idx, const ml_rx_packet_t *pkt,
                                 const uint8_t *entries, int n);

/* Hooks for ml_wg_mgr.c (wg_mgr task unless noted). */
bool ml_tailcat_client_allowed(const microlink_t *ml, const uint8_t key[32]);
uint32_t ml_tailcat_alloc_id(microlink_t *ml);
bool ml_tailcat_is_id(uint32_t vpn_ip);
/* Free peer slots for Tailcat clients that tailnet peers may not take. */
int ml_tailcat_reserved_slots(const microlink_t *ml);

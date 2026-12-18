/*
 * Portions derived from Tailcat, Copyright (c) 2020 Tailscale Inc & contributors,
 * BSD-3-Clause (the licence text is in licenses/tailcat-LICENSE at the repository root).
 *
 * esphome-tailcat: Tailcat server mode (config.tailcat).
 *
 * Tailcat (https://github.com/tailscale/tailcat, BSD-3-Clause) is WireGuard over Tailscale's
 * DERP relays and disco path discovery, with no control plane. This file makes microlink act
 * as a Tailcat server, following the server half of tailcat.go at v0.8.0:
 *
 *  - The unit's identity is microlink's own node (WireGuard) key and disco key, plus a random
 *    32-byte WireGuard pre-shared key, all kept in the "microlink" NVS namespace.
 *  - The coord task does not talk to any control plane. It points the DERP and STUN code at
 *    the one relay in the config, asks the DERP I/O task to connect, keeps STUN fresh for the
 *    CallMeMaybe endpoints, and prints the "tc..." address to the serial console once the
 *    relay is up. The address holds the pre-shared key, so it never goes to the logger
 *    (whose output also reaches the web server and the API).
 *  - A client sends a "meow" over the relay. If its node key is in config.tailcat_allow, the
 *    wg_mgr task adds it as a WireGuard and disco peer (pre-shared key, IPv6 address
 *    tcAddrForKey(client)) and answers "meowed". Anyone else gets no answer.
 *  - The tunnel is IPv6 only, as in Tailcat. The unit's tunnel address is tcAddrForKey(node
 *    key). IPv4 arriving through the tunnel is dropped (see ml_tailcat_netif_input), so a
 *    client cannot use lwIP's IPv4 forwarding to reach the LAN.
 *
 * Peers are keyed by an IPv4 "vpn_ip" all through microlink. Tailcat clients have none, so
 * each one gets an internal ID from 100.127.0.0/16 (ml_tailcat_alloc_vpn_ip). These IDs are
 * never used on the wire: they are the WireGuard allowed-IP of the peer, and IPv4 from the
 * tunnel is dropped before lwIP sees it.
 */
#include "microlink_internal.h"
#include "ml_tailcat_wire.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "nvs.h"
#include "lwip/ip6_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/prot/ip.h"
#include "lwip/tcpip.h"

static const char *TAG = "ml_tailcat";

#define TC_NVS_NAMESPACE   "microlink"   /* same namespace as the keys: a factory reset clears both */
#define TC_NVS_KEY_PSK     "tc_psk"
#define TC_DEFAULT_REGION  900           /* local label only; never on the wire for an embedded node */
#define TC_VPN_ID_BASE     0x647F0000u   /* 100.127.0.0: internal peer IDs, see the top of the file */
#define TC_ADDRESS_MAX     512

/* ---------------------------------------------------------------------------
 * Pre-shared key
 * ------------------------------------------------------------------------- */

static void tc_load_or_generate_psk(microlink_t *ml) {
    nvs_handle_t h;
    if (nvs_open(TC_NVS_NAMESPACE, NVS_READWRITE, &h) != ESP_OK) {
        /* Same as the node key in this case: it works, but the address changes every boot. */
        esp_fill_random(ml->tailcat_psk, sizeof(ml->tailcat_psk));
        ESP_LOGW(TAG, "NVS unavailable: the pre-shared key (and the address) will not survive a reboot");
        return;
    }
    size_t len = sizeof(ml->tailcat_psk);
    if (nvs_get_blob(h, TC_NVS_KEY_PSK, ml->tailcat_psk, &len) != ESP_OK || len != sizeof(ml->tailcat_psk)) {
        esp_fill_random(ml->tailcat_psk, sizeof(ml->tailcat_psk));
        if (nvs_set_blob(h, TC_NVS_KEY_PSK, ml->tailcat_psk, sizeof(ml->tailcat_psk)) != ESP_OK ||
            nvs_commit(h) != ESP_OK) {
            ESP_LOGW(TAG, "Could not save the pre-shared key: the address will change on reboot");
        } else {
            ESP_LOGI(TAG, "Generated a new pre-shared key");
        }
    }
    nvs_close(h);
}

/* ---------------------------------------------------------------------------
 * Init / deinit (microlink_init / microlink_destroy, before any task runs)
 * ------------------------------------------------------------------------- */

esp_err_t ml_tailcat_init(microlink_t *ml) {
    const microlink_config_t *c = &ml->config;

    if (!c->tailcat_derp_host || !c->tailcat_derp_host[0] ||
        strlen(c->tailcat_derp_host) >= sizeof(ml->derp_regions[0].nodes[0].hostname)) {
        ESP_LOGE(TAG, "tailcat_derp_host missing or too long");
        return ESP_ERR_INVALID_ARG;
    }
    if (c->tailcat_derp_ipv4 && c->tailcat_derp_ipv4[0] && microlink_parse_ip(c->tailcat_derp_ipv4) == 0) {
        ESP_LOGE(TAG, "tailcat_derp_ipv4 is not a dotted IPv4 address");
        return ESP_ERR_INVALID_ARG;
    }
    if (c->tailcat_allow_count > 0 && !c->tailcat_allow) {
        return ESP_ERR_INVALID_ARG;
    }

    /* Own copy of the allow list: the caller's array need not outlive the call. */
    ml->tailcat_allow = NULL;
    if (c->tailcat_allow_count > 0) {
        ml->tailcat_allow = ml_psram_malloc((size_t)c->tailcat_allow_count * 32);
        if (!ml->tailcat_allow) return ESP_ERR_NO_MEM;
        memcpy(ml->tailcat_allow, c->tailcat_allow, (size_t)c->tailcat_allow_count * 32);
    } else {
        ESP_LOGW(TAG, "Tailcat allow list is empty: no client can connect");
    }
    ml->config.tailcat_allow = NULL;   /* only ml->tailcat_allow is used from here on */

    tc_load_or_generate_psk(ml);
    ml_tc_addr_for_key(ml->wg_public_key, ml->tailcat_ip6);
    ml->tailcat_next_vpn_ip = 2;   /* as Tailcat: the server is 1, clients 2, 3, ... never reused */

    /* The one relay: home region for the DERP I/O task and STUN primary (ml_stun.c reads
     * nodes[0] of the home region). Nothing else writes derp_regions in this mode: the
     * coord task that parses DERP maps does not run. */
    uint16_t region = c->tailcat_region_id ? c->tailcat_region_id : TC_DEFAULT_REGION;
    ml_derp_region_t *r = &ml->derp_regions[0];
    memset(r, 0, sizeof(*r));
    r->region_id = region;
    strlcpy(r->code, "tc", sizeof(r->code));
    strlcpy(r->name, "Tailcat", sizeof(r->name));
    strlcpy(r->nodes[0].hostname, c->tailcat_derp_host, sizeof(r->nodes[0].hostname));
    if (c->tailcat_derp_ipv4) strlcpy(r->nodes[0].ipv4, c->tailcat_derp_ipv4, sizeof(r->nodes[0].ipv4));
    r->nodes[0].derp_port = c->tailcat_derp_port;
    r->node_count = 1;
    ml->derp_region_count = 1;
    ml->derp_home_region = region;
    ml->derp_region_default = region;

    /* The address: node key, disco key, pre-shared key and the embedded relay. */
    ml->tailcat_address = ml_psram_malloc(TC_ADDRESS_MAX);
    if (!ml->tailcat_address) {
        ml_tailcat_deinit(ml);
        return ESP_ERR_NO_MEM;
    }
    ml_tc_derp_node_t node = {
        .host = c->tailcat_derp_host,
        .ipv4 = c->tailcat_derp_ipv4,
        .ipv6 = NULL,
        .derp_port = (c->tailcat_derp_port == 443) ? 0 : c->tailcat_derp_port,
        .stun_port = 0,
    };
    ml_tc_conn_info_t ci = { .psk = ml->tailcat_psk, .node = &node, .region_id = 0 };
    memcpy(ci.server_public, ml->wg_public_key, 32);
    memcpy(ci.disco_public, ml->disco_public_key, 32);
    if (ml_tc_encode_address(&ci, ml->tailcat_address, TC_ADDRESS_MAX) == 0) {
        ESP_LOGE(TAG, "Could not encode the Tailcat address");
        ml_tailcat_deinit(ml);
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Tailcat server: relay %s, %u allowed client(s)",
             c->tailcat_derp_host, (unsigned)c->tailcat_allow_count);
    return ESP_OK;
}

void ml_tailcat_deinit(microlink_t *ml) {
    if (!ml) return;
    if (ml->tailcat_address) {
        memset(ml->tailcat_address, 0, TC_ADDRESS_MAX);
        free(ml->tailcat_address);
        ml->tailcat_address = NULL;
    }
    free(ml->tailcat_allow);
    ml->tailcat_allow = NULL;
    memset(ml->tailcat_psk, 0, sizeof(ml->tailcat_psk));
}

size_t microlink_tailcat_address(const microlink_t *ml, char *out, size_t out_len) {
    if (!ml || !out || out_len == 0 || !ml->config.tailcat || !ml->tailcat_address) return 0;
    size_t n = strlen(ml->tailcat_address);
    if (n + 1 > out_len) return 0;
    memcpy(out, ml->tailcat_address, n + 1);
    return n;
}

/* ---------------------------------------------------------------------------
 * Helpers for the wg_mgr task
 * ------------------------------------------------------------------------- */

bool ml_tailcat_client_allowed(const microlink_t *ml, const uint8_t key[32]) {
    bool ok = false;
    for (unsigned i = 0; i < ml->config.tailcat_allow_count; i++) {
        ok |= ml_tc_key_equal(ml->tailcat_allow[i], key);   /* no early exit */
    }
    return ok;
}

uint32_t ml_tailcat_alloc_vpn_ip(microlink_t *ml) {
    if (ml->tailcat_next_vpn_ip > 0xFFFE) return 0;   /* 65k meows: give up rather than wrap */
    return TC_VPN_ID_BASE + ml->tailcat_next_vpn_ip++;
}

/* netif->input of the WireGuard netif in Tailcat mode: IPv6 goes on to tcpip_input, anything
 * else is dropped here. wireguardif calls this after decryption and its source check. */
err_t ml_tailcat_netif_input(struct pbuf *p, struct netif *inp) {
    if (p && p->len >= 1 && IP_HDR_GET_VERSION(p->payload) == 6) {
        return tcpip_input(p, inp);
    }
    pbuf_free(p);
    return ERR_OK;   /* consumed */
}

/* ---------------------------------------------------------------------------
 * IPv6 route hook (CONFIG_LWIP_HOOK_IP6_ROUTE_CUSTOM)
 *
 * The unit's tunnel address is a dynamic-style /128 in fd7a:115c:a1e0::/48, and each client
 * is another /128 in that /48 with a different /64. lwIP's ip6_route only matches a netif on
 * the same /64, so without this hook replies to clients would go to the Wi-Fi default route.
 * Runs on the tcpip thread. s_tc_netif is set and cleared on the tcpip thread too (see
 * ml_tailcat_set_route_netif).
 * ------------------------------------------------------------------------- */

static struct netif *s_tc_netif;

void ml_tailcat_set_route_netif(struct netif *netif) {   /* tcpip thread only */
    s_tc_netif = netif;
}

#if defined(CONFIG_LWIP_HOOK_IP6_ROUTE_CUSTOM)
struct netif *lwip_hook_ip6_route(const ip6_addr_t *src, const ip6_addr_t *dest) {
    (void)src;
    /* No up/link check: wireguardif takes the link down while no peer has a session, and a
     * reply must then still go to the tunnel (which starts a handshake or refuses it), never
     * out of Wi-Fi in clear text. s_tc_netif is only set while the netif exists. */
    struct netif *n = s_tc_netif;
    if (!n || !dest) return NULL;
    /* fd7a:115c:a1e0::/48 (addr[] is in network order) */
    if ((dest->addr[0] == PP_HTONL(0xfd7a115cUL)) &&
        ((dest->addr[1] & PP_HTONL(0xffff0000UL)) == PP_HTONL(0xa1e00000UL))) {
        return n;
    }
    return NULL;
}
#endif

/* ---------------------------------------------------------------------------
 * Coord task body in Tailcat mode
 * ------------------------------------------------------------------------- */

static bool s_tc_printed;   /* the address goes to the console once per boot, not per instance */

static void tc_print_address(const microlink_t *ml) {
    /* Serial console only (the ESP-IDF console), not ESP_LOG: logger output also reaches
     * the web server's log stream and the API. The address is the key to the unit. */
    printf("\n[tailcat] address: %s\n[tailcat] tunnel: ", ml->tailcat_address);
    for (int i = 0; i < 16; i += 2) {
        printf("%02x%02x%s", ml->tailcat_ip6[i], ml->tailcat_ip6[i + 1], i < 14 ? ":" : "\n");
    }
    fflush(stdout);
}

static void tc_send_stun(microlink_t *ml) {
    ml->stun_last_probe_ms = ml_get_time_ms();
    if (ml->stun_primary_ip) {
        ml_stun_send_probe_to(ml, ml->stun_primary_ip, ML_STUN_PRIMARY_PORT);
    }
}

static void tc_handle_stun(microlink_t *ml) {
    ml_rx_packet_t pkt;
    while (xQueueReceive(ml->stun_rx_queue, &pkt, 0) == pdTRUE) {
        uint32_t ip;
        uint16_t port;
        if (ml_stun_parse_response(pkt.data, pkt.len, &ip, &port)) {
            if (ip != ml->stun_public_ip || port != ml->stun_public_port) {
                ESP_LOGI(TAG, "STUN: public endpoint changed (port %u)", port);
            }
            ml->stun_public_ip = ip;
            ml->stun_public_port = port;
            ml->stun_retry_count = 0;
            xEventGroupSetBits(ml->events, ML_EVT_STUN_COMPLETE);
        }
        free(pkt.data);
    }
}

void ml_tailcat_coord_run(microlink_t *ml) {
    ml->state = ML_STATE_CONNECTING;

    /* STUN against the relay (nodes[0] of the home region), for CallMeMaybe endpoints. */
    ml_stun_resolve_servers(ml);
    ml->stun_retry_count = 1;
    tc_send_stun(ml);

    /* No control plane: wg_mgr may bring the tunnel up now (vpn_ip stays 0, the IPv4
     * address is unused), and the DERP I/O task may connect. */
    xEventGroupSetBits(ml->events, ML_EVT_COORD_REGISTERED);
    xEventGroupSetBits(ml->events, ML_EVT_DERP_CONNECT_REQ);

    bool up = false;          /* relay connection as last reported to the app */
    uint64_t last_keepalive_ms = 0;
    uint64_t last_restun_ms = ml_get_time_ms();

    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
        uint64_t now = ml_get_time_ms();
        tc_handle_stun(ml);

        /* microlink_start / microlink_rebind send commands meant for the control-plane client.
         * Drain them (the queue would fill and make rebind block); a reconnect request means
         * the network may have changed, so STUN again. The DERP I/O task reconnects itself. */
        ml_coord_cmd_t cmd;
        while (xQueueReceive(ml->coord_cmd_queue, &cmd, 0) == pdTRUE) {
            if (cmd == ML_CMD_FORCE_RECONNECT) {
                ml->stun_retry_count = 1;
                tc_send_stun(ml);
                last_restun_ms = now;
            }
        }

        /* Retry STUN every 2 s until an answer, then every t_stun_interval_ms. */
        if (ml->stun_retry_count > 0 && ml->stun_retry_count <= ML_STUN_MAX_RETRIES &&
            now - ml->stun_last_probe_ms > ML_STUN_RETRY_INTERVAL_MS) {
            ml->stun_retry_count++;
            tc_send_stun(ml);
        }
        if (now - last_restun_ms > ml->t_stun_interval_ms) {
            ml->stun_retry_count = 1;
            tc_send_stun(ml);
            last_restun_ms = now;
        }

        bool connected = ml->derp.connected;
        if (connected != up) {
            /* Report relay up and down, so "connected" means reachable. */
            up = connected;
            ml->state = up ? ML_STATE_CONNECTED : ML_STATE_CONNECTING;
            if (up) {
                ml->connected_at_ms = now;
                ESP_LOGI(TAG, "Relay connected; Tailcat server ready");
                if (!s_tc_printed) {
                    s_tc_printed = true;
                    tc_print_address(ml);
                }
            } else {
                ESP_LOGW(TAG, "Relay connection lost; the DERP task is reconnecting");
            }
            if (ml->state_cb) ml->state_cb(ml, ml->state, ml->state_cb_data);
        }
        if (connected) {
            /* NotePreferred every 60 s, as the Tailscale coord path does. */
            if (now - last_keepalive_ms > 60000) {
                uint8_t *ka = malloc(1);
                if (ka) {
                    *ka = 0x01;
                    ml_derp_tx_item_t item = { .data = ka, .len = 1, .frame_type = 0x07 };
                    memset(item.dest_pubkey, 0, 32);
                    if (xQueueSend(ml->derp_tx_queue, &item, 0) != pdTRUE) free(ka);
                }
                last_keepalive_ms = now;
            }
        }

        xEventGroupWaitBits(ml->events, ML_EVT_SHUTDOWN_REQUEST, pdFALSE, pdFALSE, pdMS_TO_TICKS(200));
    }
}

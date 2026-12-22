/*
 * Portions derived from Tailcat, Copyright (c) 2020 Tailscale Inc & contributors,
 * BSD-3-Clause (the licence text is in licenses/tailcat-LICENSE at the repository root).
 *
 * esphome-tailcat: Tailcat server (config.tailcat), alone or beside the tailnet.
 *
 * Tailcat (https://github.com/tailscale/tailcat, BSD-3-Clause) is WireGuard over Tailscale's
 * DERP relays and disco path discovery, with no control plane. This file makes microlink act
 * as a Tailcat server, following the server half of tailcat.go at v0.8.0. Tailcat is kept
 * apart from the tailnet (docs/adr/0001):
 *
 *  - Its own identity: a WireGuard node key, a disco key and a 32-byte pre-shared key, in the
 *    "microlink" NVS namespace under their own names. The node key is the WireGuard device's
 *    second identity (wireguardif_set_identity), so one interface and one UDP socket serve
 *    both networks and a handshake goes to the key it was made for.
 *  - Its own relay connection (ml_relay_t), with its own queue, event group and reader and
 *    writer tasks, logged in with the Tailcat node key. It dials the configured relay and
 *    never comes from or changes the tailnet's DERP map.
 *  - A client sends a "meow" over that relay. If its node key is in config.tailcat_allow, the
 *    wg_mgr task adds it as a Tailcat client (ML_PEER_KIND_TAILCAT: IPv6 only, the pre-shared
 *    key, the Tailcat identity) and answers "meowed". Anyone else gets no answer.
 *  - Its relay's writer task keeps Tailcat going (ml_tailcat_relay_tick, each loop), so a
 *    stalled control plane never holds it up. Without a tailnet ml_tailcat_coord_run is the
 *    whole coord task (STUN). Once the relay is up, the "tc..." address goes to the serial
 *    console. The address holds the pre-shared key, so it never
 *    goes to the logger (whose output also reaches the web server and the API).
 */
#include "ml_tailcat.h"
#include "ml_diag.h"
#include "ml_tailcat_wire.h"
#include "ml_diag.h"
#include "x25519.h"   /* WireGuard's, as microlink.c */
#include "wireguard.h"

#include <stdio.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "nvs.h"
#include "lwip/sockets.h"
#include "lwip/ip6_addr.h"
#include "lwip/netif.h"

static const char *TAG = "ml_tailcat";

#define TC_NVS_NAMESPACE   "microlink"   /* same namespace as the tailnet keys: a factory reset clears both */
#define TC_NVS_KEY_WG      "tc_wg_pri"
#define TC_NVS_KEY_DISCO   "tc_disco_pri"
#define TC_NVS_KEY_PSK     "tc_psk"
#define TC_NOTE_PREFERRED_MS 60000
/* The relay's task tries a lost connection three times and then waits to be asked again.
 * While the relay is down it is asked again after 5 s, the wait doubling to 60 s. */
#define TC_REDIAL_FIRST_MS   5000
#define TC_REDIAL_MAX_MS     60000

/* ---------------------------------------------------------------------------
 * Identity
 * ------------------------------------------------------------------------- */

/* Load one 32-byte secret, or make and save a new one (clamped when it is an X25519 private
 * key). *saved goes false when it will not survive a reboot. */
static void tc_load_or_make(nvs_handle_t h, bool have_nvs, const char *name, uint8_t out[32],
                            bool clamp, bool *saved) {
    size_t len = 32;
    if (have_nvs && nvs_get_blob(h, name, out, &len) == ESP_OK && len == 32) return;
    esp_fill_random(out, 32);
    if (clamp) {
        out[0] &= 248;
        out[31] &= 127;
        out[31] |= 64;
    }
    if (!have_nvs || nvs_set_blob(h, name, out, 32) != ESP_OK) *saved = false;
}

static void tc_load_identity(struct ml_tailcat *tc) {
    nvs_handle_t h = 0;
    bool have_nvs = nvs_open(TC_NVS_NAMESPACE, NVS_READWRITE, &h) == ESP_OK;
    bool saved = true;
    tc_load_or_make(h, have_nvs, TC_NVS_KEY_WG, tc->wg_private, true, &saved);
    tc_load_or_make(h, have_nvs, TC_NVS_KEY_DISCO, tc->disco_private, true, &saved);
    tc_load_or_make(h, have_nvs, TC_NVS_KEY_PSK, tc->psk, false, &saved);
    if (have_nvs) {
        if (nvs_commit(h) != ESP_OK) saved = false;
        nvs_close(h);
    }
    if (!saved) {
        ESP_LOGW(TAG, "Could not save the Tailcat keys: the address will change on reboot");
    }
    x25519_base(tc->wg_public, tc->wg_private, 1);
    x25519_base(tc->disco_public, tc->disco_private, 1);
    ml_tc_addr_for_key(tc->wg_public, tc->ip6);
}

/* ---------------------------------------------------------------------------
 * Init / start / stop / deinit
 * ------------------------------------------------------------------------- */

bool ml_tailnet_enabled(const microlink_t *ml) {
    /* Tailcat alone is the one case without a tailnet: tailcat on and no auth key. */
    return !ml->config.tailcat || (ml->config.auth_key && ml->config.auth_key[0]);
}

esp_err_t ml_tailcat_init(microlink_t *ml) {
    const microlink_config_t *c = &ml->config;

    /* A second relay connection (TLS session, queue, two task stacks) does not fit beside the
     * tailnet in internal RAM alone; esphome-tailcat supports Tailcat on PSRAM boards only. */
    if (heap_caps_get_total_size(MALLOC_CAP_SPIRAM) == 0) {
        ESP_LOGE(TAG, "Tailcat needs PSRAM, which this board does not have");
        return ESP_ERR_NOT_SUPPORTED;
    }

    if (c->tailcat_allow_count > 0 && !c->tailcat_allow) {
        return ESP_ERR_INVALID_ARG;
    }

    struct ml_tailcat *tc = ml_psram_calloc(1, sizeof(*tc));
    if (!tc) return ESP_ERR_NO_MEM;
    ml->tc = tc;   /* from here on ml_tailcat_deinit cleans up */
    tc->conn.sockfd = -1;
    tc->wake_fd = -1;

    /* Own copy of the allow list: the caller's array need not outlive the call. */
    if (c->tailcat_allow_count > 0) {
        tc->allow = ml_psram_malloc((size_t)c->tailcat_allow_count * 32);
        if (!tc->allow) goto fail_mem;
        memcpy(tc->allow, c->tailcat_allow, (size_t)c->tailcat_allow_count * 32);
        tc->allow_count = c->tailcat_allow_count;
    } else {
        ESP_LOGW(TAG, "Tailcat allow list is empty: no client can connect");
    }
    ml->config.tailcat_allow = NULL;   /* only tc->allow is used from here on */

    tc_load_identity(tc);
    tc->next_id = 2;   /* as Tailcat: the server is 1, clients 2, 3, ... never reused */

    tc->tx_queue = xQueueCreate(ML_DERP_TX_QUEUE_DEPTH, sizeof(ml_derp_tx_item_t));
    tc->events = xEventGroupCreate();
    tc->keys_lock = xSemaphoreCreateMutex();
    if (!tc->tx_queue || !tc->events || !tc->keys_lock) goto fail_mem;
    ml_relay_init(&tc->relay, ml, ML_RELAY_TAILCAT, &tc->conn, tc->tx_queue, tc->events,
                  &tc->wake_fd, ML_TASK_BIT_TC_RELAY, tc->wg_public, tc->wg_private);
    tc->relay.tick = ml_tailcat_relay_tick;

    /* The relay region and the address (ml_tailcat_region.c). */
    esp_err_t err = ml_tc_region_init(ml);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Tailcat relay setup failed (%s)", esp_err_to_name(err));
        ml_tailcat_deinit(ml);
        return err;
    }

    if (tc->own_relay) {
        ESP_LOGI(TAG, "Tailcat server: relay %s, %u allowed client(s)%s", tc->host,
                 (unsigned)tc->allow_count, ml_tailnet_enabled(ml) ? ", beside the tailnet" : "");
    } else {
        ESP_LOGI(TAG, "Tailcat server: tailcat.dev region %u%s, %u allowed client(s)%s",
                 (unsigned)tc->region_id, tc->region_id ? "" : " (to be picked)",
                 (unsigned)tc->allow_count, ml_tailnet_enabled(ml) ? ", beside the tailnet" : "");
    }
    return ESP_OK;

fail_mem:
    ml_tailcat_deinit(ml);
    return ESP_ERR_NO_MEM;
}

esp_err_t ml_tailcat_start(microlink_t *ml) {
    struct ml_tailcat *tc = ml->tc;
    if (!tc) return ESP_OK;
    /* microlink_start refuses while any task of the last run is alive, so no relay task
     * runs here. Stale connect/reconnect requests from that run go. */
    xEventGroupClearBits(tc->events, 0x00FFFFFFu);
    tc->next_redial_ms = 0;   /* redial state from the last run goes too */
    tc->redial_wait_ms = 0;
    /* Same stack, priority and core as the tailnet relay's task. The bit goes up before
     * the create, as in microlink_start. */
    __atomic_fetch_or(&ml->tasks_alive, ML_TASK_BIT_TC_RELAY, __ATOMIC_RELEASE);
    if (xTaskCreatePinnedToCore(ml_relay_io_task, "ml_tc_relay", ML_TASK_DERP_TX_STACK, &tc->relay,
                                ML_TASK_DERP_TX_PRIO, NULL, ML_TASK_DERP_TX_CORE) != pdPASS) {
        __atomic_fetch_and(&ml->tasks_alive, ~ML_TASK_BIT_TC_RELAY, __ATOMIC_RELEASE);
        return ESP_FAIL;
    }
    /* With a region already known the relay can dial now; otherwise the map task asks once it
     * has picked one. */
    xSemaphoreTake(tc->lock, portMAX_DELAY);
    bool ready = tc->host[0] != '\0';
    xSemaphoreGive(tc->lock);
    if (ready) xEventGroupSetBits(tc->events, ML_EVT_DERP_CONNECT_REQ);
    return ESP_OK;
}

void ml_tailcat_deinit(microlink_t *ml) {
    if (!ml || !ml->tc) return;
    struct ml_tailcat *tc = ml->tc;
    if (tc->events) {   /* the relay was set up; its task is gone (microlink_stop) */
        ml_relay_disconnect(&tc->relay);
    }
    if (tc->wake_fd >= 0) close(tc->wake_fd);
    if (tc->tx_queue) vQueueDelete(tc->tx_queue);
    if (tc->lock) vSemaphoreDelete(tc->lock);
    if (tc->keys_lock) vSemaphoreDelete(tc->keys_lock);
    if (tc->events) vEventGroupDelete(tc->events);
    if (tc->address) {
        memset(tc->address, 0, ML_TC_ADDRESS_MAX);
        free(tc->address);
    }
    free(tc->allow);
    memset(tc, 0, sizeof(*tc));   /* keys */
    free(tc);
    ml->tc = NULL;
}

size_t microlink_tailcat_address(const microlink_t *ml, char *out, size_t out_len) {
    if (!ml || !out || out_len == 0 || !ml->tc || !ml->tc->address) return 0;
    struct ml_tailcat *tc = ml->tc;
    xSemaphoreTake(tc->lock, portMAX_DELAY);
    size_t n = strlen(tc->address);
    if (n == 0 || n + 1 > out_len) {
        n = 0;
    } else {
        memcpy(out, tc->address, n + 1);
    }
    xSemaphoreGive(tc->lock);
    return n;
}

bool microlink_tailcat_connected(const microlink_t *ml) {
    return ml && ml->tc && ml->tc->conn.connected;
}

/* ---------------------------------------------------------------------------
 * Relay hooks (ml_derp.c)
 * ------------------------------------------------------------------------- */

bool ml_tailcat_relay_target(ml_relay_t *r, const char **host, int *port) {
    struct ml_tailcat *tc = r->ml->tc;
    if (!tc || r != &tc->relay) return false;
    /* Copied under the lock into a buffer only this (the relay writer) task uses: the map
     * task may move the region while the connect runs. */
    xSemaphoreTake(tc->lock, portMAX_DELAY);
    bool ok = tc->host[0] != '\0';
    if (ok) {
        strlcpy(tc->conn_host, tc->host, sizeof(tc->conn_host));
        *port = tc->port;
    }
    xSemaphoreGive(tc->lock);
    if (ok) *host = tc->conn_host;
    return ok;
}

/* A Tailcat client's packets go on the Tailcat relay, everything else on the tailnet's.
 * Keys are unique across the two kinds: the meow handler refuses a key a tailnet peer has.
 * Called from several tasks: reads the peer table the way upstream's wg_derp_output_cb does. */
/* The relay a packet to `key` goes out on. A key of an active peer goes on that peer's
 * network's relay. A key only a removed Tailcat client had is dropped (NULL): sending it on
 * the tailnet's relay would tie the two identities together. Any other key goes on the
 * tailnet's relay, as upstream. Called from several tasks (tcpip, wg_mgr, coord). */
ml_relay_t *ml_relay_for_key(microlink_t *ml, const uint8_t key[32]) {
    if (!ml->tc || !key) return &ml->derp_relay;
    ml_relay_t *r = &ml->derp_relay;
    bool stale_tailcat = false;
    xSemaphoreTake(ml->tc->keys_lock, portMAX_DELAY);
    for (int i = 0; i < ML_MAX_PEERS; i++) {
        const ml_peer_t *p = &ml->peers[i];
        if (memcmp(p->public_key, key, 32) != 0) continue;
        if (p->active) {
            r = p->kind == ML_PEER_KIND_TAILCAT ? &ml->tc->relay : &ml->derp_relay;
            stale_tailcat = false;
            break;
        }
        if (p->kind == ML_PEER_KIND_TAILCAT) stale_tailcat = true;
    }
    xSemaphoreGive(ml->tc->keys_lock);
    return stale_tailcat ? NULL : r;
}

void ml_tailcat_keys_lock(microlink_t *ml) {
    if (ml->tc) xSemaphoreTake(ml->tc->keys_lock, portMAX_DELAY);
}

void ml_tailcat_keys_unlock(microlink_t *ml) {
    if (ml->tc) xSemaphoreGive(ml->tc->keys_lock);
}

void ml_tailcat_rebind(microlink_t *ml) {
    struct ml_tailcat *tc = ml->tc;
    if (!tc) return;
    xSemaphoreTake(tc->lock, portMAX_DELAY);
    bool have = tc->host[0] != '\0';
    xSemaphoreGive(tc->lock);
    if (have) xEventGroupSetBits(tc->events, ML_EVT_DERP_RECONNECT);
}

/* ---------------------------------------------------------------------------
 * Helpers for the wg_mgr task
 * ------------------------------------------------------------------------- */

bool ml_tailcat_client_allowed(const microlink_t *ml, const uint8_t key[32]) {
    bool ok = false;
    if (!ml->tc) return false;
    for (unsigned i = 0; i < ml->tc->allow_count; i++) {
        ok |= ml_tc_key_equal(ml->tc->allow[i], key);   /* no early exit */
    }
    return ok;
}

bool ml_tailcat_accept_endpoints(microlink_t *ml, int idx, const ml_rx_packet_t *pkt,
                                 const uint8_t *entries, int n) {
    ml_peer_t *p = &ml->peers[idx];
    if (p->kind != ML_PEER_KIND_TAILCAT) return true;
    /* Clients only send it over the relay, which names the sender. A copy replayed over UDP must
     * not bring an old list back. */
    if (!pkt->via_derp || !ml_tc_key_equal(pkt->src_pubkey, p->public_key)) {
        ML_DIAG("Address list from %s ignored: it did not come from the phone over the relay", p->hostname);
        return false;
    }
    if (ml_at_socket_is_ready()) return true;   /* the caller takes no addresses on cellular */
    int kept = 0;
    for (int i = 0; i < p->endpoint_count && i < ML_MAX_ENDPOINTS; i++) {
        if (p->endpoints[i].is_ipv6 ||
            !ml_tc_cmm_offers(entries, n, p->endpoints[i].ip, p->endpoints[i].port)) continue;
        p->endpoints[kept++] = p->endpoints[i];
    }
    if (kept < p->endpoint_count) {
        ML_DIAG("New address list from %s: %d old addresses dropped", p->hostname, p->endpoint_count - kept);
    }
    p->endpoint_count = kept;
    return true;
}

uint32_t ml_tailcat_alloc_id(microlink_t *ml) {
    /* 131k meows from new clients: give up until restart rather than wrap. */
    if (!ml->tc || ml->tc->next_id >= ~ML_TC_ID_MASK) return 0;
    return ML_TC_ID_BASE + ml->tc->next_id++;
}

bool ml_tailcat_is_id(uint32_t vpn_ip) {
    return (vpn_ip & ML_TC_ID_MASK) == ML_TC_ID_BASE;
}

int ml_tailcat_reserved_slots(const microlink_t *ml) {
    /* One slot per allowed client, but the tailnet keeps at least one. */
    if (!ml->tc || !ml_tailnet_enabled(ml)) return 0;
    int n = ml->tc->allow_count;
    return n < ML_MAX_PEERS ? n : ML_MAX_PEERS - 1;
}

/* ---------------------------------------------------------------------------
 * IPv6 route hook (CONFIG_LWIP_HOOK_IP6_ROUTE_CUSTOM)
 *
 * The unit's tunnel address is a /128 in fd7a:115c:a1e0::/48, and each client is another
 * /128 in that /48 with a different /64. lwIP's ip6_route only matches a netif on the same
 * /64, so without this hook replies to clients would go to the Wi-Fi default route. Only the
 * clients' own addresses are routed here: the /48 is also the tailnet's IPv6 range. Runs on
 * the tcpip thread, which also owns the peer table it reads; s_tc_netif is set and cleared
 * there too (ml_tailcat_set_route_netif).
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
    if (!n || !dest || !n->state) return NULL;
    const struct wireguard_device *dev = (const struct wireguard_device *)n->state;
    /* A client's address is its IPv6 /128 allowed IP (ml_wg_mgr.c); only Tailcat peers. */
    for (int x = 0; x < WIREGUARD_MAX_PEERS; x++) {
        const struct wireguard_peer *p = &dev->peers[x];
        if (!p->valid || p->identity != WIREGUARD_IDENTITY_SECOND) continue;
        for (int j = 0; j < WIREGUARD_MAX_SRC_IPS; j++) {
            const struct wireguard_allowed_ip *a = &p->allowed_source_ips[j];
            if (a->valid && IP_IS_V6(&a->ip) && ip6_addr_zoneless_eq(dest, ip_2_ip6(&a->ip))) return n;
        }
    }
    return NULL;
}
#endif

/* ---------------------------------------------------------------------------
 * Coord task
 * ------------------------------------------------------------------------- */

static void tc_print_address(struct ml_tailcat *tc) {
    /* Serial console only (the ESP-IDF console), not ESP_LOG: logger output also reaches
     * the web server's log stream and the API. The address is the key to the unit. */
    xSemaphoreTake(tc->lock, portMAX_DELAY);
    printf("\n[tailcat] address: %s\n[tailcat] tunnel: ", tc->address);
    xSemaphoreGive(tc->lock);
    for (int i = 0; i < 16; i += 2) {
        printf("%02x%02x%s", tc->ip6[i], tc->ip6[i + 1], i < 14 ? ":" : "\n");
    }
    fflush(stdout);
}

static void tc_note_preferred(struct ml_tailcat *tc) {
    uint8_t *ka = malloc(1);
    if (!ka) return;
    *ka = 0x01;
    ml_derp_tx_item_t item = { .data = ka, .len = 1, .frame_type = 0x07 };
    memset(item.dest_pubkey, 0, 32);
    if (xQueueSend(tc->tx_queue, &item, 0) != pdTRUE) free(ka);
}

/* Keeps asking a lost relay connection to come back. Without this a connection lost during a
 * network outage longer than the relay task's three tries stays down until a restart, a
 * region move or a VPN reconnect. Runs on the relay's own task, between its connect tries. */
static void tc_redial_tick(struct ml_tailcat *tc, uint64_t now, bool up) {
    if (up) {
        tc->next_redial_ms = 0;
        tc->redial_wait_ms = 0;
        return;
    }
    if (ml_shutdown_requested(tc->relay.ml)) return;
    /* A request still waiting for the task, or a region not known yet (the map task asks once it
     * has one): nothing to do, and the wait is timed from when the task is free again. */
    xSemaphoreTake(tc->lock, portMAX_DELAY);
    bool have_host = tc->host[0] != '\0';
    xSemaphoreGive(tc->lock);
    if (!have_host ||
        (xEventGroupGetBits(tc->events) & (ML_EVT_DERP_CONNECT_REQ | ML_EVT_DERP_RECONNECT))) {
        tc->next_redial_ms = 0;
        return;
    }
    if (tc->next_redial_ms == 0) {
        /* The task has just given up (or finished the last try): wait, longer each time. */
        if (tc->redial_wait_ms == 0) {
            tc->redial_wait_ms = TC_REDIAL_FIRST_MS;
        } else if (tc->redial_wait_ms < TC_REDIAL_MAX_MS) {
            tc->redial_wait_ms *= 2;
            if (tc->redial_wait_ms > TC_REDIAL_MAX_MS) tc->redial_wait_ms = TC_REDIAL_MAX_MS;
        }
        tc->next_redial_ms = now + tc->redial_wait_ms;
        return;
    }
    if (now < tc->next_redial_ms) return;
    tc->next_redial_ms = 0;
    ESP_LOGW(TAG, "Tailcat relay still down, connecting again after %lus",
             (unsigned long)(tc->redial_wait_ms / 1000));
    ML_DIAG("Tailcat relay: still down, connecting again");
    xEventGroupSetBits(tc->events, ML_EVT_DERP_CONNECT_REQ);
}

void ml_tailcat_relay_tick(ml_relay_t *r) {
    microlink_t *ml = r->ml;
    struct ml_tailcat *tc = ml->tc;
    if (!tc) return;
    uint64_t now = ml_get_time_ms();

    /* The relay is asked to connect by ml_tailcat_start or the map task; from then on its
     * writer task reconnects by itself (derp_wanted). */
    bool up = tc->conn.connected;
    if (up != tc->connected) {
        tc->connected = up;
        if (up) {
            ESP_LOGI(TAG, "Tailcat relay connected");
            tc->last_note_preferred_ms = now;   /* the connect sent one */
        } else {
            ESP_LOGW(TAG, "Tailcat relay connection lost; reconnecting");
        }
    }
    /* Print the address once the relay is up, and again whenever it changes (a new region). */
    uint32_t gen = __atomic_load_n(&tc->address_gen, __ATOMIC_SEQ_CST);
    if (up && gen != tc->printed_gen) {
        tc->printed_gen = gen;
        tc_print_address(tc);
    }
    tc_redial_tick(tc, now, up);
    ml_tc_region_tick(ml, now, up);
    /* NotePreferred every 60 s, as the tailnet coord path does for its relay. */
    if (up && now - tc->last_note_preferred_ms > TC_NOTE_PREFERRED_MS) {
        tc_note_preferred(tc);
        tc->last_note_preferred_ms = now;
    }
}

/* Without a tailnet nothing else runs STUN: the public endpoint for CallMeMaybe. */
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
    struct ml_tailcat *tc = ml->tc;
    ml->state = ML_STATE_CONNECTING;
    if (!tc) {   /* cannot happen: microlink_init fails without a tailnet or Tailcat */
        xEventGroupWaitBits(ml->events, ML_EVT_SHUTDOWN_REQUEST, pdFALSE, pdFALSE, portMAX_DELAY);
        return;
    }

    ml_stun_resolve_servers(ml);
    ml->stun_retry_count = 1;
    tc_send_stun(ml);
    tc->last_restun_ms = ml_get_time_ms();

    /* No control plane: wg_mgr may bring the tunnel up now (vpn_ip stays 0). */
    xEventGroupSetBits(ml->events, ML_EVT_COORD_REGISTERED);

    bool up = false;   /* as last reported to the app */
    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
        uint64_t now = ml_get_time_ms();
        tc_handle_stun(ml);

        /* microlink_start / microlink_rebind send commands meant for the control-plane client.
         * Drain them (the queue would fill and make rebind block); a reconnect request means
         * the network may have changed, so STUN again. */
        ml_coord_cmd_t cmd;
        while (xQueueReceive(ml->coord_cmd_queue, &cmd, 0) == pdTRUE) {
            if (cmd == ML_CMD_FORCE_RECONNECT) {
                /* microlink_rebind clears this; nothing else sets it again without a tailnet. */
                xEventGroupSetBits(ml->events, ML_EVT_COORD_REGISTERED);
                ml->stun_retry_count = 1;
                tc_send_stun(ml);
                tc->last_restun_ms = now;
            }
        }
        if (ml->stun_retry_count > 0 && ml->stun_retry_count <= ML_STUN_MAX_RETRIES &&
            now - ml->stun_last_probe_ms > ML_STUN_RETRY_INTERVAL_MS) {
            ml->stun_retry_count++;
            tc_send_stun(ml);
        }
        if (now - tc->last_restun_ms > ml->t_stun_interval_ms) {
            ml->stun_retry_count = 1;
            tc_send_stun(ml);
            tc->last_restun_ms = now;
        }

        /* Without a tailnet, the app's "connected" means the Tailcat relay is up. */
        if (tc->conn.connected != up) {
            up = tc->conn.connected;
            ml->state = up ? ML_STATE_CONNECTED : ML_STATE_CONNECTING;
            if (ml->state_cb) ml->state_cb(ml, ml->state, ml->state_cb_data);
        }
        xEventGroupWaitBits(ml->events, ML_EVT_SHUTDOWN_REQUEST, pdFALSE, pdFALSE, pdMS_TO_TICKS(200));
    }
}

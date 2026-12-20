/*
 * Portions derived from Tailcat, Copyright (c) 2020 Tailscale Inc & contributors,
 * BSD-3-Clause (the licence text is in licenses/tailcat-LICENSE at the repository root).
 *
 * esphome-tailcat: which relay region Tailcat uses, and what happens when it fails
 * (docs/adr/0004).
 *
 * Three ways to get a relay, from config:
 *  - tailcat_derp_host: a relay of your own. No map; the address embeds the relay.
 *  - tailcat_region_id: a region of https://tailcat.dev/derpmap.json, pinned.
 *  - neither: the nearest region of that map by latency, picked once when the identity is
 *    made and kept with it, as `tailcat genkey --fixed-region` does (PickBestRegion in
 *    tailcat's pickregion.go: netcheck over every region, a random one if none answers).
 * With a map region the address carries only the region ID, as the reference prints it for
 * a fixed region, and clients look the relay up in the same map.
 *
 * The map is fetched (with "Tailcat-Mode: server", as the reference server does) at start
 * and every 6 hours. A region gone from the map is replaced by the nearest other one: the
 * keys and allow list stay, the address changes. A region still in the map but not reached
 * for an hour while the map itself is reachable is reported (MICROLINK_TC_REGION_UNREACHABLE)
 * and only moved on request (microlink_tailcat_repair). A pinned region is never moved.
 *
 * The checks are scheduled by ml_tc_region_tick (Tailcat's relay writer task) and the map
 * work runs in a short-lived task (fetch, netcheck, NVS write), so neither the tailnet nor
 * Tailcat's relay waits for a fetch.
 */
#include "ml_tailcat.h"
#include "ml_tailcat_wire.h"

#include <stdio.h>
#include <string.h>

#include "cJSON.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_random.h"
#include "nvs.h"

static const char *TAG = "ml_tailcat";

#define TC_MAP_URL            "https://tailcat.dev/derpmap.json"
#define TC_MAP_MAX_BYTES      (64 * 1024)   /* PSRAM; the map was 1.4 KB in Dec 2026 */
#define TC_MAP_TIMEOUT_MS     3000          /* per connect/read */
#define TC_MAP_DEADLINE_MS    9000          /* headers and body, after connect */
#define TC_MAP_READ_CHUNK     1024          /* per read call, so the deadline is checked often */
#define TC_MAP_TASK_STACK     8192          /* TLS handshake; internal RAM (it writes NVS) */
#define TC_MAP_RECHECK_MS     (6ULL * 3600 * 1000)
#define TC_MAP_RETRY_MS       (60ULL * 1000)   /* no region yet and the fetch failed */
#define TC_UNREACHABLE_MS     (3600ULL * 1000)
#define TC_NVS_NAMESPACE      "microlink"
#define TC_NVS_KEY_REGION     "tc_region"

/* Stored with the identity (NVS "tc_region"); only for map regions. */
typedef struct {
    uint8_t version;                /* 1 */
    uint16_t region_id;
    uint16_t port;
    char code[8];
    char host[ML_TC_HOST_MAX];
    char ipv4[16];
} tc_region_rec_t;

/* ---------------------------------------------------------------------------
 * Address and region fields (call with tc->lock held)
 * ------------------------------------------------------------------------- */

static bool tc_rebuild_address_locked(struct ml_tailcat *tc) {
    ml_tc_derp_node_t node = {
        .host = tc->host,
        .ipv4 = tc->ipv4[0] ? tc->ipv4 : NULL,
        .ipv6 = NULL,
        .derp_port = (tc->port == 443) ? 0 : (uint16_t)tc->port,
        .stun_port = 0,
    };
    ml_tc_conn_info_t ci = { .psk = tc->psk };
    memcpy(ci.server_public, tc->wg_public, 32);
    memcpy(ci.disco_public, tc->disco_public, 32);
    if (tc->own_relay) {
        ci.node = &node;           /* embedded: the client needs no map */
    } else {
        ci.node = NULL;            /* region ID of the map, as a fixed-region address */
        ci.region_id = tc->region_id;
    }
    size_t n = ml_tc_encode_address(&ci, tc->address, ML_TC_ADDRESS_MAX);
    if (n == 0) return false;
    __atomic_add_fetch(&tc->address_gen, 1, __ATOMIC_SEQ_CST);
    return true;
}

/* The node a client dials in a region: the first that serves DERP, as the reference. */
static const ml_derp_node_t *tc_region_node(const ml_derp_region_t *r) {
    for (int j = 0; j < r->node_count; j++) {
        if (r->nodes[j].hostname[0] && !r->nodes[j].stun_only) return &r->nodes[j];
    }
    return NULL;
}

/* Copies a map region into tc. Returns true when the address changed. */
static bool tc_set_region_locked(struct ml_tailcat *tc, const ml_derp_region_t *r,
                                 const ml_derp_node_t *nd) {
    bool new_id = tc->region_id != r->region_id;
    tc->region_id = r->region_id;
    strlcpy(tc->region_code, r->code, sizeof(tc->region_code));
    strlcpy(tc->host, nd->hostname, sizeof(tc->host));
    strlcpy(tc->ipv4, nd->ipv4, sizeof(tc->ipv4));
    tc->port = nd->derp_port ? nd->derp_port : 443;
    return new_id && tc_rebuild_address_locked(tc);
}

static void tc_save_region(struct ml_tailcat *tc) {
    tc_region_rec_t rec = { .version = 1 };
    xSemaphoreTake(tc->lock, portMAX_DELAY);
    rec.region_id = tc->region_id;
    rec.port = (uint16_t)tc->port;
    strlcpy(rec.code, tc->region_code, sizeof(rec.code));
    strlcpy(rec.host, tc->host, sizeof(rec.host));
    strlcpy(rec.ipv4, tc->ipv4, sizeof(rec.ipv4));
    xSemaphoreGive(tc->lock);
    nvs_handle_t h;
    if (nvs_open(TC_NVS_NAMESPACE, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_set_blob(h, TC_NVS_KEY_REGION, &rec, sizeof(rec)) != ESP_OK || nvs_commit(h) != ESP_OK) {
        ESP_LOGW(TAG, "Could not save the Tailcat region: it will be picked again after a restart");
    }
    nvs_close(h);
}

static bool tc_load_region(tc_region_rec_t *rec) {
    nvs_handle_t h;
    if (nvs_open(TC_NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK) return false;
    size_t len = sizeof(*rec);
    bool ok = nvs_get_blob(h, TC_NVS_KEY_REGION, rec, &len) == ESP_OK && len == sizeof(*rec) &&
              rec->version == 1 && rec->region_id != 0 && rec->host[0];
    nvs_close(h);
    if (ok) {   /* never trust stored strings to be terminated */
        rec->code[sizeof(rec->code) - 1] = '\0';
        rec->host[sizeof(rec->host) - 1] = '\0';
        rec->ipv4[sizeof(rec->ipv4) - 1] = '\0';
    }
    return ok;
}

/* ---------------------------------------------------------------------------
 * Init (from ml_tailcat_init, before any task runs)
 * ------------------------------------------------------------------------- */

esp_err_t ml_tc_region_init(microlink_t *ml) {
    struct ml_tailcat *tc = ml->tc;
    const microlink_config_t *c = &ml->config;
    tc->lock = xSemaphoreCreateMutex();
    tc->address = ml_psram_calloc(1, ML_TC_ADDRESS_MAX);
    if (!tc->lock || !tc->address) return ESP_ERR_NO_MEM;
    tc->state = MICROLINK_TC_REGION_PENDING;

    if (c->tailcat_derp_host && c->tailcat_derp_host[0]) {
        if (strlen(c->tailcat_derp_host) >= ML_TC_HOST_MAX) return ESP_ERR_INVALID_ARG;
        if (c->tailcat_derp_ipv4 && c->tailcat_derp_ipv4[0]) {
            if (strlen(c->tailcat_derp_ipv4) >= sizeof(tc->ipv4) ||
                microlink_parse_ip(c->tailcat_derp_ipv4) == 0) {
                ESP_LOGE(TAG, "tailcat_derp_ipv4 is not a dotted IPv4 address");
                return ESP_ERR_INVALID_ARG;
            }
            strlcpy(tc->ipv4, c->tailcat_derp_ipv4, sizeof(tc->ipv4));
        }
        tc->own_relay = true;
        strlcpy(tc->host, c->tailcat_derp_host, sizeof(tc->host));
        tc->port = c->tailcat_derp_port ? c->tailcat_derp_port : 443;
        tc->state = MICROLINK_TC_REGION_OK;
        return tc_rebuild_address_locked(tc) ? ESP_OK : ESP_FAIL;
    }

    tc->pinned_region = c->tailcat_region_id;
    tc_region_rec_t rec;
    if (tc_load_region(&rec) && (!tc->pinned_region || rec.region_id == tc->pinned_region)) {
        tc->region_id = rec.region_id;
        strlcpy(tc->region_code, rec.code, sizeof(tc->region_code));
        strlcpy(tc->host, rec.host, sizeof(tc->host));
        strlcpy(tc->ipv4, rec.ipv4, sizeof(tc->ipv4));
        tc->port = rec.port ? rec.port : 443;
        tc->state = MICROLINK_TC_REGION_OK;
        if (!tc_rebuild_address_locked(tc)) return ESP_FAIL;
    }
    /* Otherwise the map task picks one; the relay waits for it (ml_tailcat_relay_target). */
    return ESP_OK;
}

/* ---------------------------------------------------------------------------
 * Map fetch, pick and the map task
 * ------------------------------------------------------------------------- */

/* Fetches the map into regions[]. Returns the number of regions, or -1. Region `want`
 * (0: none), when the map has it, is always regions[0], however many regions the map has:
 * a map cut at `max` must never look as if `want` had left it. */
static int tc_fetch_map(microlink_t *ml, ml_derp_region_t *regions, int max, uint16_t want) {
    esp_http_client_config_t cfg = {
        .url = TC_MAP_URL,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = TC_MAP_TIMEOUT_MS,
        .keep_alive_enable = false,
    };
    esp_http_client_handle_t client = esp_http_client_init(&cfg);
    if (!client) return -1;
    esp_http_client_set_header(client, "Tailcat-Mode", "server");

    int count = -1;
    char *body = NULL;
    /* Bounds, for microlink_stop's 15 s wait: the name lookup inside open has the resolver's
     * own limit, as every DNS lookup of microlink does. Each socket receive (TLS handshake,
     * headers, body) has TC_MAP_TIMEOUT_MS. The body is read in TC_MAP_READ_CHUNK pieces and
     * stops once TC_MAP_DEADLINE_MS have passed since the connection opened. tailcat.dev sends
     * Content-Length (checked Dec 2026), which the completeness check below relies on.
     * Between steps a stopping instance ends the fetch. A server trickling bytes could still
     * hold one step: tailcat.dev is TLS-verified, and an overrun stop leaks the instance
     * rather than freeing it under this task. */
    if (esp_http_client_open(client, 0) != ESP_OK) goto out;
    uint64_t deadline = ml_get_time_ms() + TC_MAP_DEADLINE_MS;   /* headers and body */
    if (xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST) goto out;
    if (esp_http_client_fetch_headers(client) < 0) goto out;
    int status = esp_http_client_get_status_code(client);
    if (status != 200) {
        ESP_LOGW(TAG, "Tailcat map: HTTP %d", status);
        goto out;
    }
    body = ml_psram_malloc(TC_MAP_MAX_BYTES + 1);
    if (!body) goto out;
    int len = 0;
    for (;;) {
        if (ml_get_time_ms() > deadline || (xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
            goto out;
        }
        int room = TC_MAP_MAX_BYTES - len;
        int n = esp_http_client_read(client, body + len, room < TC_MAP_READ_CHUNK ? room : TC_MAP_READ_CHUNK);
        if (n < 0) goto out;
        if (n == 0) break;
        len += n;
        if (len >= TC_MAP_MAX_BYTES) {
            ESP_LOGW(TAG, "Tailcat map larger than %d bytes", TC_MAP_MAX_BYTES);
            goto out;
        }
    }
    if (!esp_http_client_is_complete_data_received(client)) goto out;
    body[len] = '\0';

    cJSON *root = cJSON_Parse(body);
    cJSON *regs = root ? cJSON_GetObjectItem(root, "Regions") : NULL;
    if (cJSON_IsObject(regs) && max > 0) {
        count = 0;
        cJSON *obj;
        if (want) {   /* upstream's parser decides the ID, in both passes alike */
            cJSON_ArrayForEach(obj, regs) {
                if (!cJSON_IsObject(obj)) continue;
                ml_derp_region_from_json(&regions[0], obj);
                if (regions[0].region_id == want) {
                    count = 1;
                    break;
                }
            }
        }
        cJSON_ArrayForEach(obj, regs) {
            if (count >= max) break;
            if (!cJSON_IsObject(obj)) continue;
            ml_derp_region_from_json(&regions[count], obj);
            if (regions[count].region_id == 0) continue;
            if (want && regions[count].region_id == want) continue;   /* already regions[0] */
            count++;
        }
    }
    cJSON_Delete(root);
out:
    free(body);
    esp_http_client_close(client);
    esp_http_client_cleanup(client);
    return count;
}

static int tc_find_region(const ml_derp_region_t *regions, int n, uint16_t id) {
    for (int i = 0; i < n; i++) {
        if (regions[i].region_id == id) return i;
    }
    return -1;
}

/* PickBestRegion: lowest STUN latency (upstream netcheck), or a random usable region when
 * none answers, as the reference's ConnInfo.Expand. Never `exclude`. Returns an index. */
static int tc_pick_region(microlink_t *ml, ml_derp_region_t *regions, int n, uint16_t exclude,
                          bool *measured) {
    *measured = false;
    ml_derp_region_t *cand = ml_psram_calloc(n, sizeof(*cand));
    if (!cand) return -1;
    int m = 0;
    for (int i = 0; i < n; i++) {
        if (regions[i].region_id != exclude && ml_netcheck_region_can_be_home(&regions[i])) {
            cand[m++] = regions[i];
        }
    }
    int idx = -1;
    if (m > 0) {
        uint16_t best = ml_netcheck_pick_best_in(ml, cand, m, NULL);
        *measured = best != 0;
        if (best == 0) best = cand[esp_random() % (uint32_t)m].region_id;
        idx = tc_find_region(regions, n, best);
    }
    free(cand);
    return idx;
}

/* Moves to regions[i] (or refreshes it), saves it, and reconnects the relay if it moved. */
static void tc_apply_region(microlink_t *ml, const ml_derp_region_t *r, const char *why) {
    struct ml_tailcat *tc = ml->tc;
    const ml_derp_node_t *nd = tc_region_node(r);
    if (!nd) return;
    xSemaphoreTake(tc->lock, portMAX_DELAY);
    bool host_changed = strcmp(tc->host, nd->hostname) != 0;
    uint16_t old = tc->region_id;
    bool moved = tc_set_region_locked(tc, r, nd);
    /* A plain refresh keeps UNREACHABLE: only reaching the relay (the tick) clears it. */
    if (moved || tc->state != MICROLINK_TC_REGION_UNREACHABLE) tc->state = MICROLINK_TC_REGION_OK;
    xSemaphoreGive(tc->lock);
    if (!moved && !host_changed) return;
    tc_save_region(tc);
    if (moved) {
        if (old) {
            ESP_LOGW(TAG, "Tailcat relay moved from region %u to %u (%s) %s: clients need the new address",
                     (unsigned)old, (unsigned)r->region_id, r->code, why);
        } else {
            ESP_LOGI(TAG, "Tailcat relay: region %u (%s) %s", (unsigned)r->region_id, r->code, why);
        }
    }
    /* A relay that was never asked to connect is asked now; one that was is redialled. */
    xEventGroupSetBits(tc->events, old ? ML_EVT_DERP_RECONNECT : ML_EVT_DERP_CONNECT_REQ);
}

static void tc_map_task(void *arg) {
    microlink_t *ml = (microlink_t *)arg;
    struct ml_tailcat *tc = ml->tc;
    bool repair = __atomic_exchange_n(&tc->req_repair, false, __ATOMIC_SEQ_CST);

    xSemaphoreTake(tc->lock, portMAX_DELAY);
    uint16_t cur = tc->region_id;
    xSemaphoreGive(tc->lock);
    uint16_t want = tc->pinned_region ? tc->pinned_region : cur;

    ml_derp_region_t *regions = ml_psram_calloc(ML_MAX_DERP_REGIONS, sizeof(*regions));
    int n = regions ? tc_fetch_map(ml, regions, ML_MAX_DERP_REGIONS, want) : -1;
    if (xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST) goto done;   /* stopping */
    if (n <= 0) {
        ESP_LOGW(TAG, "Tailcat map not available (%s)", n == 0 ? "no regions" : "fetch failed");
        if (repair) __atomic_store_n(&tc->req_repair, true, __ATOMIC_SEQ_CST);   /* next check */
        goto done;
    }

    /* A region still listed but with no relay node serving DERP counts as gone. */
    int ci = cur ? tc_find_region(regions, n, cur) : -1;
    if (ci >= 0 && !tc_region_node(&regions[ci])) ci = -1;

    if (tc->pinned_region) {
        int pi = tc_find_region(regions, n, tc->pinned_region);
        if (pi < 0 || !tc_region_node(&regions[pi])) {
            ESP_LOGE(TAG, "Tailcat region %u (pinned in the config) is not in the map", (unsigned)tc->pinned_region);
            xSemaphoreTake(tc->lock, portMAX_DELAY);
            tc->state = MICROLINK_TC_REGION_MISSING;
            xSemaphoreGive(tc->lock);
        } else {
            tc_apply_region(ml, &regions[pi], "(pinned)");
        }
    } else if (cur == 0 || ci < 0 || repair) {
        bool measured = false;
        int pi = tc_pick_region(ml, regions, n, cur, &measured);
        if (pi >= 0) {
            char why[96];
            snprintf(why, sizeof(why), "(%s%s)",
                     cur == 0 ? "first pick" : (ci < 0 ? "the old region left the map" : "re-pair"),
                     measured ? ", lowest latency" : ", at random: no latency measured");
            tc_apply_region(ml, &regions[pi], why);
        } else {
            ESP_LOGE(TAG, "Tailcat map has no usable region");
            if (cur) {
                xSemaphoreTake(tc->lock, portMAX_DELAY);
                if (ci < 0) tc->state = MICROLINK_TC_REGION_MISSING;
                xSemaphoreGive(tc->lock);
            }
        }
    } else {
        tc_apply_region(ml, &regions[ci], "");   /* still there: refresh its node */
    }

    /* Not connected for an hour, yet the map came: the region itself is failing. */
    if (!tc->conn.connected && __atomic_load_n(&tc->unreachable_due, __ATOMIC_SEQ_CST)) {
        xSemaphoreTake(tc->lock, portMAX_DELAY);
        bool due = tc->state == MICROLINK_TC_REGION_OK && tc->region_id == cur && cur != 0;
        if (due) tc->state = MICROLINK_TC_REGION_UNREACHABLE;
        xSemaphoreGive(tc->lock);
        if (due) ESP_LOGW(TAG, "Tailcat relay region %u unreachable for an hour; it can be re-paired",
                          (unsigned)cur);
    }

done:
    free(regions);
    __atomic_store_n(&tc->map_running, false, __ATOMIC_SEQ_CST);
    ml_task_exit(ml, ML_TASK_BIT_TC_MAP);
}

/* Starts the map task unless one runs or the instance is stopping. Any task. */
static void tc_spawn_map_task(microlink_t *ml) {
    struct ml_tailcat *tc = ml->tc;
    if (!tc || tc->own_relay) return;
    bool idle = false;
    if (!__atomic_compare_exchange_n(&tc->map_running, &idle, true, false,
                                     __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        return;
    }
    /* Counted before the shutdown check and before it exists, so a microlink_stop that has
     * begun either sees it counted and waits, or this sees the shutdown bit and backs out.
     * (A caller racing destroy itself is outside the API: stop the instance first.) */
    __atomic_fetch_or(&ml->tasks_alive, ML_TASK_BIT_TC_MAP, __ATOMIC_SEQ_CST);
    if (xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST) {
        /* tc last touched before the count drops: a stop may free it right after. */
        __atomic_store_n(&tc->map_running, false, __ATOMIC_SEQ_CST);
        __atomic_fetch_and(&ml->tasks_alive, ~ML_TASK_BIT_TC_MAP, __ATOMIC_SEQ_CST);
        return;
    }
    if (xTaskCreate(tc_map_task, "ml_tc_map", TC_MAP_TASK_STACK, ml, 3, NULL) != pdPASS) {
        __atomic_store_n(&tc->map_running, false, __ATOMIC_SEQ_CST);
        __atomic_fetch_and(&ml->tasks_alive, ~ML_TASK_BIT_TC_MAP, __ATOMIC_SEQ_CST);
        ESP_LOGW(TAG, "Tailcat map task not started (out of memory)");
    }
}

/* ---------------------------------------------------------------------------
 * Relay writer task: schedule the checks
 * ------------------------------------------------------------------------- */

void ml_tc_region_tick(microlink_t *ml, uint64_t now, bool up) {
    struct ml_tailcat *tc = ml->tc;
    if (tc->own_relay) return;
    /* The hour without the relay counts from the last time it was up, or from when this
     * region was set (a new region gets a full hour), never while there is no region. */
    uint32_t gen = __atomic_load_n(&tc->address_gen, __ATOMIC_SEQ_CST);
    xSemaphoreTake(tc->lock, portMAX_DELAY);
    bool have_region = tc->region_id != 0;
    xSemaphoreGive(tc->lock);
    if (gen != tc->region_gen) {   /* a new region: its own hour, no old verdict */
        tc->region_gen = gen;
        tc->last_up_ms = now;
        __atomic_store_n(&tc->unreachable_due, false, __ATOMIC_SEQ_CST);
    }
    if (tc->last_up_ms == 0 || up || !have_region) tc->last_up_ms = now;
    /* A re-pair asked for while a check ran, or whose check failed: retry each minute. */
    if (__atomic_load_n(&tc->req_repair, __ATOMIC_SEQ_CST) && now >= tc->next_repair_try_ms &&
        !__atomic_load_n(&tc->map_running, __ATOMIC_SEQ_CST)) {
        tc->next_repair_try_ms = now + TC_MAP_RETRY_MS;
        tc_spawn_map_task(ml);
    }
    if (up) {
        __atomic_store_n(&tc->unreachable_due, false, __ATOMIC_SEQ_CST);
        xSemaphoreTake(tc->lock, portMAX_DELAY);
        if (tc->state == MICROLINK_TC_REGION_UNREACHABLE) tc->state = MICROLINK_TC_REGION_OK;
        xSemaphoreGive(tc->lock);
    } else if (now - tc->last_up_ms >= TC_UNREACHABLE_MS &&
               !__atomic_load_n(&tc->unreachable_due, __ATOMIC_SEQ_CST)) {
        /* Check now whether the map is reachable (and still has the region). */
        __atomic_store_n(&tc->unreachable_due, true, __ATOMIC_SEQ_CST);
        tc->next_map_check_ms = now;
    }
    if (now >= tc->next_map_check_ms) {
        tc_spawn_map_task(ml);
        tc->next_map_check_ms = now + (have_region ? TC_MAP_RECHECK_MS : TC_MAP_RETRY_MS);
        /* Unreachable is re-checked hourly while it lasts. */
        if (__atomic_load_n(&tc->unreachable_due, __ATOMIC_SEQ_CST) && tc->next_map_check_ms > now + TC_UNREACHABLE_MS) {
            tc->next_map_check_ms = now + TC_UNREACHABLE_MS;
        }
    }
}

/* ---------------------------------------------------------------------------
 * Public: status and actions
 * ------------------------------------------------------------------------- */

bool microlink_tailcat_status(const microlink_t *ml, microlink_tailcat_status_t *out) {
    if (!ml || !ml->tc || !out) return false;
    struct ml_tailcat *tc = ml->tc;
    memset(out, 0, sizeof(*out));
    xSemaphoreTake(tc->lock, portMAX_DELAY);
    out->state = tc->state;
    out->region_id = tc->region_id;
    strlcpy(out->region_code, tc->region_code, sizeof(out->region_code));
    xSemaphoreGive(tc->lock);
    out->connected = tc->conn.connected;
    out->can_repair = !tc->own_relay && !tc->pinned_region;
    return true;
}

esp_err_t microlink_tailcat_repair(microlink_t *ml) {
    if (!ml || !ml->tc) return ESP_ERR_INVALID_STATE;
    if (ml->tc->own_relay || ml->tc->pinned_region) return ESP_ERR_NOT_SUPPORTED;
    __atomic_store_n(&ml->tc->req_repair, true, __ATOMIC_SEQ_CST);
    tc_spawn_map_task(ml);   /* if one is running, the next check (or this one's retry) takes it */
    return ESP_OK;
}

esp_err_t microlink_tailcat_forget_identity(void) {
    static const char *const keys[] = { "tc_wg_pri", "tc_disco_pri", "tc_psk", TC_NVS_KEY_REGION };
    nvs_handle_t h;
    esp_err_t err = nvs_open(TC_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        esp_err_t e = nvs_erase_key(h, keys[i]);
        if (e != ESP_OK && e != ESP_ERR_NVS_NOT_FOUND) err = e;
    }
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) ESP_LOGW(TAG, "Tailcat identity erased: a new address is made at the next start");
    return err;
}

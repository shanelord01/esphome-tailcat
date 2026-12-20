/*
 * esphome-tailcat: the tailnet packet filter's glue. It reads MapResponse.PacketFilter(s)
 * into the rules of src/ml_filter.c and hooks the filter into the WireGuard netif. The coord
 * task writes the filter and the tcpip thread reads it, under one mutex; replaced rule sets
 * are freed after it is released.
 */
#include "ml_filter.h"
#include "microlink_internal.h"
#include "wireguardif.h"
#include "cJSON.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include <string.h>

static const char *TAG = "ml_filter";

static ml_filter_t s_filter;
static SemaphoreHandle_t s_lock;
static StaticSemaphore_t s_lock_buf;

static void lock(void) {
    xSemaphoreTake(s_lock, portMAX_DELAY);
}

static void unlock(void) {
    xSemaphoreGive(s_lock);
}

void ml_filter_init(void) {
    if (!s_lock) s_lock = xSemaphoreCreateMutexStatic(&s_lock_buf);
    /* Nothing new gets in until the control server's filter arrives, as the reference client
     * starts with an allow-none filter. Kept across stop and start: it is the tailnet's. */
    lock();
    s_filter.have_filter = true;
    unlock();
}

/* A port number from the control server, checked before it is cast (NaN and out-of-range
 * doubles are undefined to convert). */
static bool port_ok(const cJSON *v) {
    return cJSON_IsNumber(v) && v->valuedouble >= 0 && v->valuedouble <= 65535;
}

/* One FilterRule list to rules. NULL on failure (out of memory). */
static ml_filter_rules_t *rules_from_json(const cJSON *list) {
    ml_filter_rules_t *r = ml_filter_rules_new();
    if (!r) return NULL;
    const cJSON *rule;
    cJSON_ArrayForEach(rule, list) {
        const cJSON *dsts = cJSON_GetObjectItem(rule, "DstPorts");
        if (!cJSON_IsArray(dsts)) continue;   /* a CapGrant rule grants no network access */
        if (!ml_filter_rule_begin(r)) break;
        const cJSON *src;
        cJSON_ArrayForEach(src, cJSON_GetObjectItem(rule, "SrcIPs")) {
            if (cJSON_IsString(src)) ml_filter_rule_add_src(r, src->valuestring);
        }
        const cJSON *dst;
        cJSON_ArrayForEach(dst, dsts) {
            const cJSON *ip = cJSON_GetObjectItem(dst, "IP");
            const cJSON *ports = cJSON_GetObjectItem(dst, "Ports");
            const cJSON *first = cJSON_GetObjectItem(ports, "First");
            const cJSON *last = cJSON_GetObjectItem(ports, "Last");
            if (!cJSON_IsString(ip) || !port_ok(first) || !port_ok(last)) continue;
            ml_filter_rule_add_dst(r, ip->valuestring, (long)first->valuedouble,
                                   (long)last->valuedouble);
        }
        const cJSON *protos = cJSON_GetObjectItem(rule, "IPProto");
        const cJSON *proto;
        cJSON_ArrayForEach(proto, protos) {
            if (cJSON_IsNumber(proto) && proto->valuedouble >= 0 && proto->valuedouble <= 255)
                ml_filter_rule_add_proto(r, (long)proto->valuedouble);
            else ml_filter_rule_add_proto(r, -1);   /* unknown: listed, matches nothing */
        }
    }
    if (ml_filter_rules_failed(r)) {
        ml_filter_rules_free(r);
        return NULL;
    }
    return r;
}

/* Install rules under key (NULL removes it). On failure to build, the set is installed empty
 * so access narrows rather than widens. */
static void put(const char *key, ml_filter_rules_t *rules, bool remove) {
    if (!rules && !remove) {
        ESP_LOGE(TAG, "Out of memory building packet filter \"%s\": it allows nothing", key);
        rules = ml_filter_rules_new();
        if (!rules) {
            /* No memory even for an empty set: drop every set, which allows nothing. */
            ml_filter_rules_t *old[ML_FILTER_MAX_SETS];
            lock();
            ml_filter_clear(&s_filter, old);
            unlock();
            for (int i = 0; i < ML_FILTER_MAX_SETS; i++) ml_filter_rules_free(old[i]);
            return;
        }
    }
    lock();
    ml_filter_rules_t *old = ml_filter_put(&s_filter, key, remove ? NULL : rules);
    unlock();
    if (old == rules && rules) ESP_LOGW(TAG, "Packet filter set \"%s\" not used (too many sets, or name too long)", key);
    ml_filter_rules_free(old);
}

static void clear_all(void) {
    ml_filter_rules_t *old[ML_FILTER_MAX_SETS];
    lock();
    ml_filter_clear(&s_filter, old);
    unlock();
    for (int i = 0; i < ML_FILTER_MAX_SETS; i++) ml_filter_rules_free(old[i]);
}

void ml_filter_deny_all(void) {
    ESP_LOGE(TAG, "Packet filter could not be read: no new connections from tailnet peers "
                  "until the control server sends it again (at the latest on reconnect)");
    clear_all();
}

void ml_filter_apply(const struct cJSON *base, const struct cJSON *sets, bool new_session) {
    /* As the reference client (controlclient/map.go): a sent PacketFilter becomes the "base"
     * set, then a sent PacketFilters is applied as changes ("*": null clears all first). nil
     * means unchanged. The first map of a new session that carries either replaces what an
     * earlier session left, so a set removed while the device was away does not linger. */
    if (!cJSON_IsArray(base) && !cJSON_IsObject(sets)) return;   /* nothing sent: unchanged */
    if (new_session) clear_all();
    if (cJSON_IsArray(base)) {
        ml_filter_rules_t *r = rules_from_json(base);
        size_t n = ml_filter_rules_count(r);
        put("base", r, false);
        ESP_LOGI(TAG, "Packet filter: %u rules", (unsigned)n);
    }
    if (cJSON_IsObject(sets)) {
        const cJSON *star = cJSON_GetObjectItem(sets, "*");
        if (star && cJSON_IsNull(star)) clear_all();
        const cJSON *set;
        cJSON_ArrayForEach(set, sets) {
            if (!set->string || strcmp(set->string, "*") == 0) continue;
            if (cJSON_IsNull(set)) {
                put(set->string, NULL, true);
            } else if (cJSON_IsArray(set)) {
                put(set->string, rules_from_json(set), false);
            } else {
                put(set->string, NULL, true);   /* malformed: drop the set (narrows access) */
            }
        }
        ESP_LOGI(TAG, "Packet filter sets updated");
    }
}

static bool in_filter(const uint8_t *pkt, size_t n, void *ctx) {
    (void)ctx;
    lock();
    bool ok = ml_filter_in4(&s_filter, pkt, n);
    unlock();
    return ok;
}

static void out_note(const uint8_t *pkt, size_t n, void *ctx) {
    (void)ctx;
    if (n < 20 || pkt[9] != 17) return;   /* only UDP is tracked; skip the lock otherwise */
    lock();
    ml_filter_out4(&s_filter, pkt, n, (uint32_t)(esp_timer_get_time() / 1000));
    unlock();
}

void ml_filter_attach(void *wg_netif) {
    if (!wg_netif) return;
    wireguardif_set_ip4_filter((struct netif *)wg_netif, in_filter, out_note, NULL);
}

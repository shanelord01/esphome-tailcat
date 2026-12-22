/**
 * @file ml_key_renew.c
 * @brief esphome-tailcat: replaces an expired node key
 *
 * The control plane answers a registration with NodeKeyExpired when the node key has expired, and
 * expects a new key. A connected node is only told the date, so ml_key_renew_due() compares it with
 * the clock and has the node register again. The control plane decides, so a wrong clock costs a
 * reconnect and not a good key. The new key is a candidate until the control plane has accepted it:
 *
 * - It is saved as "wg_next" before it is first sent, so an answer lost to a power cut does not
 *   lose a key the control plane already knows. It is tried first after a restart.
 * - The current key stays in use and in NVS. A refusal (a used-up auth key, say) goes back to it,
 *   so a key whose expiry is extended in the admin console works again. The candidate stays saved
 *   and is used again for the next attempt, until a map shows the current key as valid.
 * - Once accepted it replaces the current key in NVS and a restart of the instance is asked for:
 *   WireGuard and the relay connection hold the old key.
 *
 * Everything here runs on the coord task, except the restart flag, which is read elsewhere, and
 * ml_key_renew_drop() once the tasks have ended.
 */

#include "ml_key_renew.h"
#include "esp_log.h"
#include "esp_random.h"
#include "nvs.h"
#include "x25519.h"
#include "mbedtls/platform_util.h"
#include <string.h>

static const char *TAG = "ml_key_renew";

/* The namespace and the first two names are those of load_or_generate_keys() in microlink.c. */
#define KEY_NAMESPACE "microlink"
#define KEY_PRIVATE   "wg_private"
#define KEY_PUBLIC    "wg_public"
#define KEY_NEXT      "wg_next"

/* How soon the date may cause another registration: a key the control plane still accepts means
 * the clock is wrong. */
#define DUE_RETRY_MS (60 * 60 * 1000)

/* Past the date by this much, so a clock slightly ahead does not ask too early. */
#define DUE_MARGIN_S 60

/* The wait after a refused new key: only a new auth key or a longer expiry helps. */
#define REFUSED_WAIT_MS (5 * 60 * 1000)

typedef struct {
    uint8_t *priv;
    uint8_t *pub;
    esp_err_t err;
} key_nvs_t;

/* The NVS functions below do no logging. */
static void load_next(void *arg) {
    key_nvs_t *k = (key_nvs_t *)arg;
    nvs_handle_t nvs;
    k->err = nvs_open(KEY_NAMESPACE, NVS_READONLY, &nvs);
    if (k->err != ESP_OK) return;
    size_t len = 32;
    k->err = nvs_get_blob(nvs, KEY_NEXT, k->priv, &len);
    if (k->err == ESP_OK && len != 32) k->err = ESP_FAIL;
    nvs_close(nvs);
}

static void save_next(void *arg) {
    key_nvs_t *k = (key_nvs_t *)arg;
    nvs_handle_t nvs;
    k->err = nvs_open(KEY_NAMESPACE, NVS_READWRITE, &nvs);
    if (k->err != ESP_OK) return;
    k->err = nvs_set_blob(nvs, KEY_NEXT, k->priv, 32);
    if (k->err == ESP_OK) k->err = nvs_commit(nvs);
    nvs_close(nvs);
}

static void erase_next(void *arg) {
    key_nvs_t *k = (key_nvs_t *)arg;
    nvs_handle_t nvs;
    k->err = nvs_open(KEY_NAMESPACE, NVS_READWRITE, &nvs);
    if (k->err != ESP_OK) return;
    k->err = nvs_erase_key(nvs, KEY_NEXT);
    if (k->err == ESP_OK) k->err = nvs_commit(nvs);
    nvs_close(nvs);
}

/* The candidate becomes the current key. */
static void save_current(void *arg) {
    key_nvs_t *k = (key_nvs_t *)arg;
    nvs_handle_t nvs;
    k->err = nvs_open(KEY_NAMESPACE, NVS_READWRITE, &nvs);
    if (k->err != ESP_OK) return;
    k->err = nvs_set_blob(nvs, KEY_PRIVATE, k->priv, 32);
    if (k->err == ESP_OK) k->err = nvs_set_blob(nvs, KEY_PUBLIC, k->pub, 32);
    if (k->err == ESP_OK) k->err = nvs_commit(nvs);
    if (k->err == ESP_OK) {
        nvs_erase_key(nvs, KEY_NEXT);   /* left behind, it only means one more renewal */
        nvs_commit(nvs);
    }
    nvs_close(nvs);
}

static esp_err_t run_nvs(void (*fn)(void *), microlink_t *ml) {
    key_nvs_t k = { .priv = ml->key_renew.priv, .pub = ml->key_renew.pub, .err = ESP_FAIL };
    fn(&k);
    return k.err;
}

/* Takes up the saved candidate. ESP_ERR_NVS_NOT_FOUND if there is none. */
static esp_err_t resume(microlink_t *ml) {
    esp_err_t err = run_nvs(load_next, ml);
    if (err != ESP_OK) return err;
    ml->key_renew.saved = true;
    if (memcmp(ml->key_renew.priv, ml->wg_private_key, 32) == 0) {
        /* Already the current key: only its removal was cut off. */
        ml_key_renew_drop(ml);
        ml_key_renew_settled(ml);
        return ESP_ERR_NVS_NOT_FOUND;
    }
    x25519_base(ml->key_renew.pub, ml->key_renew.priv, 1);
    ml->key_renew.active = true;
    ESP_LOGW(TAG, "Registering with the saved new node key");
    return ESP_OK;
}

/* Takes up the saved candidate or makes one, which ml_key_renew_before_register() saves. Does
 * nothing when NVS cannot be read: a new one would replace a key the control plane may know. */
static void begin(microlink_t *ml) {
    esp_err_t err = resume(ml);
    if (err == ESP_OK) return;
    if (err != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGW(TAG, "Could not look for a saved new node key (%d)", (int)err);
        return;
    }
    uint8_t *priv = ml->key_renew.priv;
    esp_fill_random(priv, 32);
    priv[0] &= 248;
    priv[31] &= 127;
    priv[31] |= 64;
    x25519_base(ml->key_renew.pub, priv, 1);
    ml->key_renew.saved = false;
    ml->key_renew.active = true;
    ESP_LOGW(TAG, "The node key has expired: registering with a new one");
}

void ml_key_renew_drop(microlink_t *ml) {
    mbedtls_platform_zeroize(ml->key_renew.priv, sizeof(ml->key_renew.priv));
    ml->key_renew.active = false;
}

bool ml_key_renew_before_register(microlink_t *ml) {
    if (ml->key_renew.restart) return false;   /* saved: the next instance registers with it */
    ml->key_renew.status = 0;
    /* Not without an auth key: it would ask for a login although the old key may work. */
    if (!ml->key_renew.checked && !ml->key_renew.active && ml->config.auth_key && ml->config.auth_key[0]) {
        esp_err_t err = resume(ml);
        ml->key_renew.checked = err == ESP_OK || err == ESP_ERR_NVS_NOT_FOUND;
    }
    /* The last map said Expired: don't spend a round trip on the old key. */
    if (ml->key_expired && !ml->key_renew.active) begin(ml);
    if (ml->key_renew.active && !ml->key_renew.saved) {
        /* Not sent before it is saved, see above. */
        if (run_nvs(save_next, ml) != ESP_OK) {
            ESP_LOGE(TAG, "Could not save the new node key, trying again");
            return false;
        }
        ml->key_renew.saved = true;
    }
    return true;
}

bool ml_key_renew_due(microlink_t *ml, int64_t now_s, uint64_t now_ms) {
    /* A clock that is not set yet reads 1970, before any expiry date. */
    if (ml->key_expiry_epoch <= 0 || now_s <= ml->key_expiry_epoch + DUE_MARGIN_S) return false;
    if (ml->key_renew.asked && now_ms - ml->key_renew.asked_ms < DUE_RETRY_MS) return false;
    ml->key_renew.asked = true;
    ml->key_renew.asked_ms = now_ms;
    return true;
}

void ml_key_renew_settled(microlink_t *ml) {
    if (ml->key_renew.active || !ml->key_renew.saved) return;
    if (run_nvs(erase_next, ml) == ESP_OK) ml->key_renew.saved = false;
}

const uint8_t *ml_key_renew_priv(const microlink_t *ml) {
    return ml->key_renew.active ? ml->key_renew.priv : ml->wg_private_key;
}

const uint8_t *ml_key_renew_pub(const microlink_t *ml) {
    return ml->key_renew.active ? ml->key_renew.pub : ml->wg_public_key;
}

/* :status is the first field of a response (RFC 9113 8.3), after any table size updates. It is an
 * entry of the HPACK static table (RFC 7541 appendix A: 8 = 200 to 14 = 500), or a literal value
 * under name index 8 to 14, plain or Huffman coded. The first digit is all that is needed. */
void ml_key_renew_headers(microlink_t *ml, const uint8_t *p, size_t len, uint8_t flags) {
    static const uint8_t indexed[] = { 2, 2, 2, 3, 4, 4, 5 };
    size_t i = ((flags & 0x08) ? 1 : 0) + ((flags & 0x20) ? 5 : 0);   /* PADDED, PRIORITY */
    while (i < len && (p[i] & 0xe0) == 0x20) {
        if ((p[i++] & 0x1f) == 0x1f) {
            while (i < len && (p[i] & 0x80)) i++;
            i++;
        }
    }
    if (i >= len) return;
    uint8_t b = p[i];
    if (b >= 0x88 && b <= 0x8e) {
        ml->key_renew.status = indexed[b - 0x88];
        return;
    }
    uint8_t name;
    if ((b & 0xc0) == 0x40) {
        name = b & 0x3f;            /* literal, added to the table */
    } else if ((b & 0xe0) == 0) {
        name = b & 0x0f;            /* literal, not added or never to be added */
    } else {
        return;
    }
    if (name < 8 || name > 14 || i + 2 >= len) return;
    /* Huffman: '0' to '2' are 5 bits (00000 to 00010), '3' to '9' are 6 bits from 011001. */
    uint8_t v = p[i + 2];
    uint8_t digit;
    if (!(p[i + 1] & 0x80)) {
        digit = v - '0';
    } else if ((v >> 3) <= 2) {
        digit = v >> 3;
    } else {
        digit = (v >> 2) - 0x19 + 3;
    }
    if (digit >= 1 && digit <= 5) ml->key_renew.status = digit;
}

bool ml_key_renew_expired(microlink_t *ml) {
    if (ml->key_renew.active) {
        ESP_LOGE(TAG, "The control plane calls the new node key expired as well");
        ml_key_renew_refused(ml);
        ml_key_renew_settled(ml);
        return false;
    }
    ml->key_renew.expired = true;
    begin(ml);
    return true;
}

void ml_key_renew_refused(microlink_t *ml) {
    if (!ml->key_renew.active) return;
    ESP_LOGW(TAG, "The new node key was not accepted, going back to the old one. The auth key may be used up or expired");
    ml_key_renew_drop(ml);
    /* Not before the old key was called expired: it may work again. */
    ml->key_renew.wait = ml->key_renew.expired;
    /* Try the old key next, in case its expiry was extended meanwhile. */
    ml->key_expired = false;
}

uint32_t ml_key_renew_backoff(microlink_t *ml, uint32_t backoff_ms) {
    if (!ml->key_renew.wait) return backoff_ms;
    ml->key_renew.wait = false;
    return REFUSED_WAIT_MS;
}

bool ml_key_renew_unclear(microlink_t *ml) {
    if (ml->key_renew.status != 4) return false;
    ml_key_renew_refused(ml);
    return true;
}

bool ml_key_renew_answer(microlink_t *ml, bool authorized, bool unauthorized) {
    if (!ml->key_renew.active) return false;
    uint8_t st = ml->key_renew.status;
    if (!((authorized && (st == 2 || st == 0)) || (unauthorized && st == 2))) {
        return ml_key_renew_unclear(ml);
    }
    if (run_nvs(save_current, ml) != ESP_OK) {
        /* The candidate stays: the next attempt registers it again and saves it again. */
        ESP_LOGE(TAG, "Could not save the new node key, trying again");
        return false;
    }
    ESP_LOGW(TAG, "New node key accepted and saved");
    ml_key_renew_drop(ml);
    ml->key_renew.saved = false;
    ml->key_renew.restart = true;
    return false;
}

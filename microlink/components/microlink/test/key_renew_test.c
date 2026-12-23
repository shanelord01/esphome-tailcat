/* Host test for src/ml_key_renew.c: which key is registered, saved and kept in each outcome. */
#include "ml_key_renew.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

/* NVS with the three key names. */
static struct { const char *name; uint8_t v[32]; bool set; } nv[] = {
    { "wg_private", {0}, false }, { "wg_public", {0}, false }, { "wg_next", {0}, false } };
enum { PRIV, PUB, NEXT };
static uint8_t fill = 0x10;
static int writes;
static bool nvs_fails, read_fails;

static int slot(const char *k) {
    for (int i = 0; i < 3; i++) if (strcmp(nv[i].name, k) == 0) return i;
    assert(0);
    return 0;
}
void esp_fill_random(void *b, size_t n) { memset(b, fill++, n); }
esp_err_t nvs_open(const char *ns, int mode, nvs_handle_t *h) {
    assert(strcmp(ns, "microlink") == 0);
    *h = 1;
    return nvs_fails && mode == NVS_READWRITE ? ESP_FAIL : ESP_OK;
}
esp_err_t nvs_get_blob(nvs_handle_t h, const char *k, void *v, size_t *n) {
    (void)h;
    if (read_fails) return ESP_FAIL;
    if (!nv[slot(k)].set) return ESP_ERR_NVS_NOT_FOUND;
    assert(*n == 32);
    memcpy(v, nv[slot(k)].v, 32);
    return ESP_OK;
}
esp_err_t nvs_set_blob(nvs_handle_t h, const char *k, const void *v, size_t n) {
    (void)h;
    assert(n == 32);
    memcpy(nv[slot(k)].v, v, n);
    nv[slot(k)].set = true;
    writes++;
    return ESP_OK;
}
esp_err_t nvs_erase_key(nvs_handle_t h, const char *k) { (void)h; nv[slot(k)].set = false; return ESP_OK; }
esp_err_t nvs_commit(nvs_handle_t h) { (void)h; return ESP_OK; }
void nvs_close(nvs_handle_t h) { (void)h; }
void mbedtls_platform_zeroize(void *b, size_t n) { memset(b, 0, n); }
int x25519_base(uint8_t *out, const uint8_t *s, int c) {
    (void)c;
    for (int i = 0; i < 32; i++) out[i] = s[i] ^ 0xff;
    return 0;
}

static microlink_t fresh(const char *auth_key) {
    microlink_t m;
    memset(&m, 0, sizeof(m));
    memset(m.wg_private_key, 1, 32);
    memset(m.wg_public_key, 2, 32);
    m.config.auth_key = auth_key;
    return m;
}

static int status_of(const uint8_t *p, size_t n, uint8_t flags) {
    microlink_t m = fresh(NULL);
    ml_key_renew_headers(&m, p, n, flags);
    return m.key_renew.status;
}
#define STATUS(flags, ...) status_of((const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__}), flags)

int main(void) {
    /* HTTP status class. */
    assert(STATUS(4, 0x88) == 2 && STATUS(4, 0x8c) == 4 && STATUS(4, 0x8d) == 4 && STATUS(4, 0x8e) == 5);
    assert(STATUS(4, 0x48, 0x03, '4', '0', '1') == 4);
    assert(STATUS(4, 0x48, 0x82, 0x68, 0x01) == 4);            /* 401, Huffman: 011010 00000 00001 */
    assert(STATUS(4, 0x08, 0x82, 0x6c, 0x03) == 5);            /* 5xx, Huffman, not added */
    assert(STATUS(4, 0x48, 0x82, 0x10, 0x01) == 2);            /* 2xx, Huffman */
    assert(STATUS(4, 0x3f, 0xe1, 0x1f, 0x88) == 2);            /* after a table size update */
    assert(STATUS(4 | 8 | 0x20, 1, 0, 0, 0, 0, 9, 0x8c, 0) == 4);
    assert(STATUS(4, 0x48) == 0 && STATUS(4, 0x3f) == 0 && STATUS(4, 0xbe) == 0 && STATUS(0x28, 1) == 0);

    /* A key that has not expired is left alone. */
    microlink_t m = fresh("k");
    assert(ml_key_renew_before_register(&m) && !m.key_renew.active);
    assert(ml_key_renew_pub(&m) == m.wg_public_key && ml_key_renew_priv(&m) == m.wg_private_key);
    ml_key_renew_refused(&m);
    m.key_renew.status = 2;
    ml_key_renew_answer(&m, true, false);
    assert(!m.key_renew.active && !m.key_renew.restart && writes == 0);

    /* NodeKeyExpired: a new key is saved as a candidate and registered. */
    assert(ml_key_renew_expired(&m) && m.key_renew.active);
    assert(ml_key_renew_pub(&m) == m.key_renew.pub && ml_key_renew_priv(&m) == m.key_renew.priv);
    assert((m.key_renew.priv[0] & 7) == 0 && (m.key_renew.priv[31] & 0xc0) == 0x40);
    uint8_t want[32];
    memcpy(want, m.key_renew.priv, 32);
    nvs_fails = true;                                   /* not sent before it is saved */
    assert(!ml_key_renew_before_register(&m) && m.key_renew.active);
    nvs_fails = false;
    assert(ml_key_renew_before_register(&m));
    assert(nv[NEXT].set && memcmp(nv[NEXT].v, want, 32) == 0 && !nv[PRIV].set && writes == 1);

    /* Answers that prove nothing: 5xx and a lost answer keep it, a 401 goes back to the old key. */
    assert(ml_key_renew_before_register(&m));
    ml_key_renew_unclear(&m);
    m.key_renew.status = 5;
    ml_key_renew_answer(&m, false, true);
    ml_key_renew_answer(&m, true, false);
    m.key_renew.status = 2;
    ml_key_renew_answer(&m, false, false);
    assert(m.key_renew.active && !m.key_renew.restart && !nv[PRIV].set);
    m.key_renew.status = 4;
    ml_key_renew_answer(&m, false, true);
    assert(!m.key_renew.active && !m.key_renew.restart && !nv[PRIV].set);
    assert(ml_key_renew_before_register(&m) && ml_key_renew_pub(&m) == m.wg_public_key);

    /* NVS cannot be read: no other key is made in its place. */
    read_fails = true;
    assert(ml_key_renew_expired(&m) && !m.key_renew.active && memcmp(nv[NEXT].v, want, 32) == 0);
    read_fails = false;

    /* The next attempt uses the same candidate and writes nothing. */
    assert(ml_key_renew_expired(&m) && memcmp(want, m.key_renew.priv, 32) == 0 && writes == 1);

    /* So does the first one after a restart, but only with an auth key. An unreadable NVS is read
     * again at the next attempt. */
    m = fresh(NULL);
    assert(ml_key_renew_before_register(&m) && !m.key_renew.active);
    m = fresh("k");
    read_fails = true;
    assert(ml_key_renew_before_register(&m) && !m.key_renew.active);
    read_fails = false;
    assert(ml_key_renew_before_register(&m) && m.key_renew.active && memcmp(want, m.key_renew.priv, 32) == 0);

    /* Accepted, but the save fails: the same key is offered again, no restart. */
    m.key_renew.status = 2;
    nvs_fails = true;
    assert(!ml_key_renew_answer(&m, true, false));
    assert(m.key_renew.active && !m.key_renew.restart && memcmp(want, m.key_renew.priv, 32) == 0);

    /* Accepted and saved: restart asked for, no further registration, candidate gone. */
    nvs_fails = false;
    ml_key_renew_answer(&m, true, false);
    assert(memcmp(nv[PRIV].v, want, 32) == 0 && nv[PUB].v[1] == (want[1] ^ 0xff) && !nv[NEXT].set);
    assert(m.key_renew.restart && !m.key_renew.active && m.key_renew.priv[5] == 0);
    assert(!ml_key_renew_before_register(&m));

    /* Expired in the last map: starts with a new key. Waiting for approval counts as accepted. */
    m = fresh("k");
    m.key_expired = true;
    assert(ml_key_renew_before_register(&m) && m.key_renew.active);
    m.key_renew.status = 2;
    ml_key_renew_answer(&m, false, true);
    assert(m.key_renew.restart);

    /* Refused: the old key is tried next. */
    m = fresh("k");
    m.key_expired = true;
    assert(ml_key_renew_before_register(&m) && m.key_renew.active);
    ml_key_renew_refused(&m);
    assert(!m.key_renew.active && !m.key_expired && nv[NEXT].set);
    assert(ml_key_renew_backoff(&m, 16000) == 16000);   /* the old key may work: ask soon */

    /* A map that shows the old key as valid removes the candidate. */
    assert(ml_key_renew_expired(&m));
    ml_key_renew_settled(&m);
    assert(nv[NEXT].set);
    m.key_renew.status = 4;
    assert(ml_key_renew_unclear(&m));
    assert(ml_key_renew_backoff(&m, 16000) == 300000 && ml_key_renew_backoff(&m, 16000) == 16000);
    ml_key_renew_settled(&m);
    assert(!nv[NEXT].set && !m.key_renew.saved);

    /* A candidate that is already the current key is only removed. */
    memcpy(nv[NEXT].v, m.wg_private_key, 32);
    nv[NEXT].set = true;
    m.key_renew.checked = false;
    assert(ml_key_renew_before_register(&m) && !m.key_renew.active && !nv[NEXT].set);

    /* A new key called expired as well is forgotten. */
    assert(ml_key_renew_expired(&m) && ml_key_renew_before_register(&m) && nv[NEXT].set);
    assert(!ml_key_renew_expired(&m) && !m.key_renew.active && !nv[NEXT].set);
    /* The date: not without one, not before it, not with a clock that is not set. Then hourly. */
    m = fresh("k");
    assert(!ml_key_renew_due(&m, 1800000000, 1000));
    m.key_expiry_epoch = 1800000000;
    assert(!ml_key_renew_due(&m, 5, 1000) && !ml_key_renew_due(&m, 1800000060, 1000));
    assert(ml_key_renew_due(&m, 1800000061, 1000));
    assert(!m.key_expired && !m.key_renew.active);      /* the control plane decides */
    assert(!ml_key_renew_due(&m, 1800000121, 61000));
    assert(ml_key_renew_due(&m, 1800003601, 3601000));
    m.key_expiry_epoch = 1815552000;                    /* extended */
    assert(!ml_key_renew_due(&m, 1800009000, 9001000));

    puts("key_renew: ok");
    return 0;
}

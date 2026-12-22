/* Host stubs: what ml_key_renew.c needs from microlink and ESP-IDF. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef struct {
    uint8_t wg_private_key[32], wg_public_key[32];
    bool key_expired;
    int64_t key_expiry_epoch;
    struct { const char *auth_key; } config;
    struct { uint8_t priv[32], pub[32]; bool active, saved, checked, asked, expired, wait; uint64_t asked_ms; uint8_t status; volatile bool restart; } key_renew;
} microlink_t;
typedef int esp_err_t;
typedef int nvs_handle_t;
#define ESP_OK 0
#define ESP_FAIL -1
#define ESP_ERR_NVS_NOT_FOUND 0x1102
#define NVS_READONLY 0
#define NVS_READWRITE 1
#define ESP_LOGW(tag, ...) ((void)(tag))
#define ESP_LOGE(tag, ...) ((void)(tag))
void esp_fill_random(void *buf, size_t len);
esp_err_t nvs_open(const char *ns, int mode, nvs_handle_t *h);
esp_err_t nvs_set_blob(nvs_handle_t h, const char *key, const void *v, size_t len);
esp_err_t nvs_get_blob(nvs_handle_t h, const char *key, void *v, size_t *len);
esp_err_t nvs_erase_key(nvs_handle_t h, const char *key);
esp_err_t nvs_commit(nvs_handle_t h);
void nvs_close(nvs_handle_t h);
void mbedtls_platform_zeroize(void *buf, size_t len);
int x25519_base(uint8_t *out, const uint8_t *scalar, int clamp);

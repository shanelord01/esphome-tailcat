/*
 * Portions derived from Tailcat, Copyright (c) 2020 Tailscale Inc & contributors,
 * BSD-3-Clause (the licence text is in licenses/tailcat-LICENSE at the repository root).
 *
 * Tailcat wire formats: see include/ml_tailcat_wire.h. Pure C: built into the firmware and
 * into the host test (test/tailcat_wire_test.c), which checks the address encoding byte for
 * byte against Tailcat's own Go encoder.
 */
#include "ml_tailcat_wire.h"

#include <string.h>

/* ---- CBOR (RFC 8949), only the subset Tailcat's address uses ------------------------ */

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    bool overflow;
} cbor_w_t;

static void cbor_put(cbor_w_t *w, const void *data, size_t n) {
    if (w->overflow || n > w->cap - w->len) {
        w->overflow = true;
        return;
    }
    memcpy(w->buf + w->len, data, n);
    w->len += n;
}

/* Major type (0..7) with an unsigned argument, shortest form as RFC 8949 4.2.1 requires
 * (Go's fxamacker/cbor encodes the same way). */
static void cbor_head(cbor_w_t *w, uint8_t major, uint64_t v) {
    uint8_t b[9];
    size_t n;
    uint8_t m = (uint8_t)(major << 5);
    if (v < 24) {
        b[0] = m | (uint8_t)v;
        n = 1;
    } else if (v <= 0xFF) {
        b[0] = m | 24;
        b[1] = (uint8_t)v;
        n = 2;
    } else if (v <= 0xFFFF) {
        b[0] = m | 25;
        b[1] = (uint8_t)(v >> 8);
        b[2] = (uint8_t)v;
        n = 3;
    } else if (v <= 0xFFFFFFFFu) {
        b[0] = m | 26;
        for (int i = 0; i < 4; i++) b[1 + i] = (uint8_t)(v >> (24 - 8 * i));
        n = 5;
    } else {
        b[0] = m | 27;
        for (int i = 0; i < 8; i++) b[1 + i] = (uint8_t)(v >> (56 - 8 * i));
        n = 9;
    }
    cbor_put(w, b, n);
}

static void cbor_text(cbor_w_t *w, const char *s) {
    size_t n = strlen(s);
    cbor_head(w, 3, n);
    cbor_put(w, s, n);
}

static void cbor_bytes(cbor_w_t *w, const uint8_t *p, size_t n) {
    cbor_head(w, 2, n);
    cbor_put(w, p, n);
}

static bool nonempty(const char *s) { return s && s[0]; }

/* ---- base64url without padding (Go base64.RawURLEncoding) -------------------------- */

static size_t b64url_encode(const uint8_t *in, size_t n, char *out, size_t out_cap) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t need = (n / 3) * 4 + ((n % 3) ? (n % 3) + 1 : 0);
    if (need + 1 > out_cap) return 0;
    size_t o = 0;
    size_t i = 0;
    for (; i + 3 <= n; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
    } else if (n - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
    }
    out[o] = '\0';
    return o;
}

/* ---- Address ---------------------------------------------------------------------- */

/* Clears a buffer that held key material; volatile so the compiler cannot drop it. */
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* Field order and names follow wire.go (wireConnInfo, wireRegion, wireNode); fxamacker/cbor
 * writes struct fields in declaration order, so this matches Go byte for byte. Fields Go
 * zeroes before encoding (region ID, code and name, node name and region ID) are omitted. */
size_t ml_tc_encode_address(const ml_tc_conn_info_t *ci, char *out, size_t out_len) {
    if (!ci || !out || out_len < 3) return 0;
    out[0] = '\0';   /* "" on every failure below */
    if (ci->node) {
        if (!nonempty(ci->node->host)) return 0;
    } else if (ci->region_id <= 0) {
        return 0;
    }

    uint8_t buf[384];
    cbor_w_t w = { .buf = buf, .cap = sizeof(buf) };

    unsigned fields = 2 + (ci->psk ? 1 : 0) + 1;   /* p, k, [q], r or i */
    cbor_head(&w, 5, fields);
    cbor_text(&w, "p");
    cbor_bytes(&w, ci->server_public, ML_TC_KEY_LEN);
    cbor_text(&w, "k");
    cbor_bytes(&w, ci->disco_public, ML_TC_KEY_LEN);
    if (ci->psk) {
        cbor_text(&w, "q");
        cbor_bytes(&w, ci->psk, ML_TC_PSK_LEN);
    }
    /* "y" (hybrid handshake) is never set: microlink has no hybrid post-quantum WireGuard. */
    if (ci->node) {
        const ml_tc_derp_node_t *n = ci->node;
        cbor_text(&w, "r");
        cbor_head(&w, 4, 1);              /* one region */
        cbor_head(&w, 5, 1);              /* region: {"N": [...]} */
        cbor_text(&w, "N");
        cbor_head(&w, 4, 1);              /* one node */
        unsigned nf = 1 + nonempty(n->ipv4) + nonempty(n->ipv6) + (n->stun_port != 0) +
                      (n->derp_port != 0);
        cbor_head(&w, 5, nf);
        cbor_text(&w, "h");
        cbor_text(&w, n->host);
        if (nonempty(n->ipv4)) { cbor_text(&w, "4"); cbor_text(&w, n->ipv4); }
        if (nonempty(n->ipv6)) { cbor_text(&w, "6"); cbor_text(&w, n->ipv6); }
        if (n->stun_port) { cbor_text(&w, "s"); cbor_head(&w, 0, n->stun_port); }
        if (n->derp_port) { cbor_text(&w, "d"); cbor_head(&w, 0, n->derp_port); }
    } else {
        cbor_text(&w, "i");
        cbor_head(&w, 0, (uint64_t)ci->region_id);
    }
    if (w.overflow) {
        wipe(buf, sizeof(buf));   /* holds the pre-shared key */
        return 0;
    }

    out[0] = 't';
    out[1] = 'c';
    size_t n = b64url_encode(buf, w.len, out + 2, out_len - 2);
    wipe(buf, sizeof(buf));
    if (n == 0) {
        out[0] = '\0';
        return 0;
    }
    return n + 2;
}

void ml_tc_addr_for_key(const uint8_t key[ML_TC_KEY_LEN], uint8_t out[16]) {
    static const uint8_t prefix[6] = { 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0 };
    memcpy(out, prefix, 6);
    memcpy(out + 6, key, 10);
}

/* ---- Meow ------------------------------------------------------------------------- */

static const uint8_t k_meow_magic[4] = { 'm', 'e', 'o', 'w' };

bool ml_tc_is_meow(const uint8_t *pkt, size_t len) {
    return pkt && len >= 4 && memcmp(pkt, k_meow_magic, 4) == 0;
}

bool ml_tc_parse_meow_ping(const uint8_t *pkt, size_t len,
                           uint8_t node_key[ML_TC_KEY_LEN], uint8_t disco_key[ML_TC_KEY_LEN]) {
    if (!ml_tc_is_meow(pkt, len) || len < ML_TC_MEOW_PING_LEN || pkt[4] != 0x01) return false;
    static const uint8_t zero[ML_TC_KEY_LEN] = { 0 };
    if (memcmp(pkt + 5 + 32, zero, ML_TC_KEY_LEN) == 0) return false;
    memcpy(node_key, pkt + 5, ML_TC_KEY_LEN);
    memcpy(disco_key, pkt + 5 + 32, ML_TC_KEY_LEN);
    return true;
}

void ml_tc_parse_meow_instance(const uint8_t *pkt, size_t len, uint8_t out[ML_TC_MEOW_INSTANCE_LEN]) {
    memset(out, 0, ML_TC_MEOW_INSTANCE_LEN);
    if (len >= ML_TC_MEOW_PING_LEN + ML_TC_MEOW_INSTANCE_LEN) {
        memcpy(out, pkt + ML_TC_MEOW_PING_LEN, ML_TC_MEOW_INSTANCE_LEN);
    }
}

void ml_tc_encode_meowed(uint8_t out[ML_TC_MEOWED_LEN]) {
    memcpy(out, k_meow_magic, 4);
    out[4] = 0x02;
}

bool ml_tc_cmm_offers(const uint8_t *entries, int n, uint32_t ip, uint16_t port) {
    const uint8_t want[18] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
                               (uint8_t)(ip >> 24), (uint8_t)(ip >> 16), (uint8_t)(ip >> 8), (uint8_t)ip,
                               (uint8_t)(port >> 8), (uint8_t)port };
    for (int i = 0; i < n; i++) {
        if (memcmp(entries + i * 18, want, sizeof(want)) == 0) return true;
    }
    return false;
}

/* ---- Keys ------------------------------------------------------------------------- */

bool ml_tc_key_equal(const uint8_t a[ML_TC_KEY_LEN], const uint8_t b[ML_TC_KEY_LEN]) {
    uint8_t d = 0;
    for (int i = 0; i < ML_TC_KEY_LEN; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool ml_tc_parse_hex_key(const char *s, uint8_t out[ML_TC_KEY_LEN]) {
    if (!s) return false;
    if (strncmp(s, "nodekey:", 8) == 0) s += 8;
    if (strlen(s) != 2 * ML_TC_KEY_LEN) return false;
    for (int i = 0; i < ML_TC_KEY_LEN; i++) {
        int hi = hexval(s[2 * i]);
        int lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

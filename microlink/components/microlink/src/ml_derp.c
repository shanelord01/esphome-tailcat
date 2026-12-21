/**
 * @file ml_derp.c
 * @brief Unified DERP I/O Task + Connection Management
 *
 * Single task handles BOTH reading and writing to DERP TLS connection.
 * This eliminates the need for a TLS mutex since only one task touches
 * the SSL context. Matches v1's single-threaded DERP model.
 *
 * Architecture:
 * - Poll for incoming DERP frames (TLS read) every iteration
 * - Drain TX queue between reads (TLS write)
 * - No mutex needed — single task owns the SSL context exclusively
 *
 * Backpressure strategy (from tailscaled):
 * When queue is full, dequeue oldest packet and retry up to 3 times.
 * If still full, drop the new packet.
 *
 * Reference: tailscale/wgengine/magicsock/derp.go (runDerpWriter)
 *            tailscale/derp/derphttp/derphttp_client.go
 */

#include "microlink_internal.h"
#include "ml_diag.h"        /* esphome-tailcat */
#include "ml_tailcat_wire.h" /* esphome-tailcat: ml_tc_is_meow for the diagnostics log */
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/error.h"
#include "esp_vfs_eventfd.h"
#include <sys/select.h>
#include <unistd.h>
#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
#include "esp_crt_bundle.h"   /* esphome-tailcat: Tailcat's relay is always verified */
#endif
#if !CONFIG_ML_DERP_VERIFY_CERT && !defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
/* ML_DERP_VERIFY_CERT depends on the bundle, so turning the bundle off
 * silently turns relay certificate checking off as well. Say so. */
#warning "MBEDTLS_CERTIFICATE_BUNDLE is disabled: DERP relay TLS certificates will not be verified (ML_DERP_VERIFY_CERT unavailable)"
#endif
#include "nacl_box.h"
#include <string.h>
#include <errno.h>
#include <fcntl.h>

static const char *TAG = "ml_derp";

static esp_err_t relay_connect(ml_relay_t *r);   /* esphome-tailcat: was ml_derp_connect */

/* Timeout for DERP connection handshake operations */
#define DERP_CONNECT_TIMEOUT_MS  10000

/* ============================================================================
 * Custom BIO callbacks for TLS I/O
 *
 * These wrap the socket layer (ml_read_sock/ml_write_sock) so that both
 * lwIP and AT socket backends work transparently.
 *
 * recv is provided as a blocking recv (f_recv). With the recv_timeout BIO
 * (f_recv_timeout) combined with mbedtls_ssl_conf_read_timeout, the TLS 1.3
 * handshake fails with MBEDTLS_ERR_SSL_BAD_INPUT_DATA (Bad input
 * parameters), so we align with the scheme that already works on the
 * control plane side (coord_bio_recv in ml_coord_tls.c). Timeouts are
 * enforced by SO_RCVTIMEO on the socket; a timeout surfaces as EAGAIN ->
 * MBEDTLS_ERR_SSL_WANT_READ.
 * ========================================================================== */

/**
 * Custom blocking recv for mbedtls BIO (f_recv signature, no timeout arg).
 * SO_RCVTIMEO on the socket bounds the wait; a timeout surfaces as
 * EAGAIN/EWOULDBLOCK which we map to MBEDTLS_ERR_SSL_WANT_READ.
 */
static int ml_derp_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    if (fd < 0) return MBEDTLS_ERR_NET_INVALID_CONTEXT;

    int ret = (int)ml_read_sock(fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        if (errno == EPIPE || errno == ECONNRESET) {
            return MBEDTLS_ERR_NET_CONN_RESET;
        }
        if (errno == EINTR) {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    if (ret == 0) {
        return MBEDTLS_ERR_NET_CONN_RESET;
    }
    return ret;
}

/**
 * Custom send for mbedtls BIO.
 */
static int ml_derp_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    if (fd < 0) return MBEDTLS_ERR_NET_INVALID_CONTEXT;

    int ret = (int)ml_write_sock(fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        if (errno == EPIPE || errno == ECONNRESET) {
            return MBEDTLS_ERR_NET_CONN_RESET;
        }
        if (errno == EINTR) {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return ret;
}

/**
 * Common cleanup for failure paths in ml_derp_connect() after TLS init.
 *
 * Previously we only closed the socket and never freed the mbedTLS
 * contexts, leaking entropy/ctr_drbg/ssl_conf on every connection failure,
 * and — for failures after a successful ssl_setup — the ~20KB TLS I/O
 * buffers as well (internal RAM, since CONFIG_MBEDTLS_INTERNAL_MEM_ALLOC=y).
 * Combined with infinite retries, internal RAM shrank monotonically,
 * making mbedtls_ssl_setup's ALLOC_FAILED -> handshake's Bad input
 * parameters progressively worse on its own. So always free everything.
 *
 * mbedtls_*_free() zeroizes the structs after freeing, so a later
 * ml_derp_disconnect() freeing the same contexts is not a double free.
 */
static void derp_tls_abort(ml_relay_t *r, int sock) {
    mbedtls_ssl_free(&r->conn->ssl);
    mbedtls_ssl_config_free(&r->conn->ssl_conf);
#if ML_TLS_LEGACY_RNG
    mbedtls_ctr_drbg_free(&r->conn->ctr_drbg);
    mbedtls_entropy_free(&r->conn->entropy);
#endif
    if (sock >= 0) {
        ml_close_sock(sock);
    }
    r->conn->sockfd = -1;
}

/* esphome-tailcat: quiet-link check (ml_relay_io_task). Relays send a keepalive every 60 s. */
#define ML_RELAY_WRITE_WAIT_MS 5000
#define ML_RELAY_QUIET_MS       75000
#define ML_RELAY_PROBE_WAIT_MS  20000

/* DERP frame types */
#define DERP_FRAME_SERVER_KEY   0x01
#define DERP_FRAME_CLIENT_INFO  0x02
#define DERP_FRAME_SERVER_INFO  0x03
#define DERP_FRAME_SEND_PACKET  0x04
#define DERP_FRAME_RECV_PACKET  0x05
#define DERP_FRAME_KEEP_ALIVE   0x06
#define DERP_FRAME_NOTE_PREFERRED 0x07
#define DERP_FRAME_PEER_GONE    0x08
#define DERP_FRAME_PING         0x12
#define DERP_FRAME_PONG         0x13

/* DISCO magic bytes: "TS" + sparkles emoji UTF-8 */
static const uint8_t DISCO_MAGIC[6] = { 'T', 'S', 0xf0, 0x9f, 0x92, 0xac };

/* ============================================================================
 * TLS Read/Write Helpers
 * ========================================================================== */

/**
 * Read exactly `len` bytes via TLS with timeout and WANT_READ retry.
 * Returns number of bytes read on success, -1 on error, -2 on timeout.
 */
static int derp_tls_read_all(ml_relay_t *r, uint8_t *data, size_t len, int timeout_ms) {
    size_t received = 0;
    uint64_t start_ms = ml_get_time_ms();

    while (received < len) {
        if (timeout_ms > 0 && (ml_get_time_ms() - start_ms) > (uint64_t)timeout_ms) {
            ESP_LOGW(TAG, "derp_tls_read_all timeout (%d/%d bytes in %dms)",
                     (int)received, (int)len, timeout_ms);
            return -2;
        }

        int ret = mbedtls_ssl_read(&r->conn->ssl, data + received, len - received);
        if (ret < 0) {
            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                vTaskDelay(pdMS_TO_TICKS(10));
                continue;
            }
            if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                ESP_LOGW(TAG, "DERP server closed connection");
                return -1;
            }
            ESP_LOGE(TAG, "TLS read failed: -0x%04x", -ret);
            return -1;
        }
        if (ret == 0) {
            ESP_LOGW(TAG, "TLS connection closed by peer (%d/%d bytes)",
                     (int)received, (int)len);
            return -1;
        }
        received += ret;
    }
    return (int)received;
}

/**
 * Read a DERP frame header (5 bytes: type + 4-byte BE length) with timeout.
 */
static esp_err_t derp_recv_frame_header(ml_relay_t *r, uint8_t *type,
                                          uint32_t *len, int timeout_ms) {
    uint8_t header[5];
    int ret = derp_tls_read_all(r, header, 5, timeout_ms);
    if (ret < 0) {
        return (ret == -2) ? ESP_ERR_TIMEOUT : ESP_FAIL;
    }

    *type = header[0];
    *len = ((uint32_t)header[1] << 24) |
           ((uint32_t)header[2] << 16) |
           ((uint32_t)header[3] << 8) |
           (uint32_t)header[4];

    return ESP_OK;
}

/**
 * Write exactly `len` bytes via TLS with WANT_WRITE retry.
 * Returns bytes written on success, -1 on error.
 * No mutex needed — called only from the DERP I/O task.
 */
static int derp_tls_write_all(ml_relay_t *r, const uint8_t *data, size_t len) {
    size_t written = 0;
    int retries = 0;
    /* How long a write may make no progress before the link is given up. On a lossy mobile link a
     * lost TCP segment holds the send buffer full while it is resent, often for well over a second,
     * and 500 ms dropped healthy links there. Any progress resets the count. */
    const int max_retries = ML_RELAY_WRITE_WAIT_MS / 10;

    while (written < len) {
        int ret = mbedtls_ssl_write(&r->conn->ssl, data + written, len - written);
        if (ret < 0) {
            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                vTaskDelay(pdMS_TO_TICKS(10));
                if (++retries > max_retries) {
                    ESP_LOGW(TAG, "TLS write timeout after %d retries", retries);
                    return -1;
                }
                continue;
            }
            ESP_LOGE(TAG, "TLS write failed: -0x%04x", -ret);
            return -1;
        }
        written += ret;
        retries = 0;
    }
    return (int)written;
}

/* Write a complete DERP frame via TLS */
static int derp_write_frame(ml_relay_t *r, uint8_t type,
                             const uint8_t *payload, uint32_t len) {
    /* 5-byte header: 1 type + 4 length (big-endian) */
    uint8_t header[5];
    header[0] = type;
    header[1] = (len >> 24) & 0xFF;
    header[2] = (len >> 16) & 0xFF;
    header[3] = (len >> 8) & 0xFF;
    header[4] = len & 0xFF;

    if (derp_tls_write_all(r, header, 5) < 0) return -1;

    if (len > 0 && payload) {
        if (derp_tls_write_all(r, payload, len) < 0) return -1;
    }
    return 0;
}

/* Send a packet to a peer via DERP */
static int derp_send_packet(ml_relay_t *r, const uint8_t *dest_key,
                              const uint8_t *data, size_t len) {
    /* SendPacket frame: 32-byte dest key + payload */
    size_t frame_len = 32 + len;
    uint8_t *frame = malloc(frame_len);
    if (!frame) return -1;

    memcpy(frame, dest_key, 32);
    memcpy(frame + 32, data, len);

    int ret = derp_write_frame(r, DERP_FRAME_SEND_PACKET, frame, frame_len);
    if (ret < 0) {
        ESP_LOGW(TAG, "derp_send_packet FAILED: dest=%02x%02x%02x%02x len=%d",
                 dest_key[0], dest_key[1], dest_key[2], dest_key[3], (int)len);
    }
    free(frame);
    return ret;
}

/* ============================================================================
 * DERP Frame Reading and Dispatch (runs on DERP I/O task)
 * ========================================================================== */

/* Packet classification */
typedef enum {
    PKT_DISCO,
    PKT_STUN,
    PKT_WIREGUARD,
    PKT_UNKNOWN,
} pkt_type_t;

static pkt_type_t classify_packet(const uint8_t *data, size_t len) {
    if (len >= 20 && (data[0] == 0x00 || data[0] == 0x01) && data[1] == 0x01) {
        return PKT_STUN;
    }
    if (len >= 62 && memcmp(data, DISCO_MAGIC, 6) == 0) {
        return PKT_DISCO;
    }
    if (len >= 4) {
        return PKT_WIREGUARD;
    }
    return PKT_UNKNOWN;
}

/* esphome-tailcat: names for the diagnostics log. */
static const char *diag_relay_name(const ml_relay_t *r) {
    return r->id == ML_RELAY_TAILCAT ? "Tailcat" : "tailnet";
}

/* What a relayed or direct packet is, for the diagnostics log. NULL for WireGuard data, which
 * is only counted: one line per tunnelled packet would bury everything else. */
static const char *diag_packet_kind(const uint8_t *data, size_t len, bool tailcat) {
    if (len >= 62 && memcmp(data, DISCO_MAGIC, 6) == 0) return "disco";
    if (tailcat && ml_tc_is_meow(data, len)) return "Tailcat join";
    if (len >= 4) {
        switch (data[0]) {
        case 1: return "WireGuard handshake start";
        case 2: return "WireGuard handshake reply";
        case 3: return "WireGuard cookie";
        case 4: return NULL;
        default: break;
        }
    }
    return "unknown";
}

static void route_derp_packet(ml_relay_t *r, uint8_t *data, size_t len,
                               const uint8_t *src_pubkey) {
    pkt_type_t type = classify_packet(data, len);

    ml_rx_packet_t pkt = {
        .data = data,
        .len = len,
        .via_derp = true,
        .relay = r->id,   /* esphome-tailcat: the relay it came on */
    };
    memcpy(pkt.src_pubkey, src_pubkey, 32);

    QueueHandle_t target = (type == PKT_DISCO) ? r->ml->disco_rx_queue : r->ml->wg_rx_queue;
    if (xQueueSend(target, &pkt, 0) != pdTRUE) {
        r->diag_dropped++; /* esphome-tailcat */
        ML_DIAG("%s relay: packet from %02x%02x%02x%02x dropped, receive queue full", /* esphome-tailcat */
                diag_relay_name(r), ML_DIAG_K4(src_pubkey));
        free(data);
    } else {
        ml_wg_mgr_wake(r->ml);
    }
}

/* Dispatch a received DERP frame */
static void dispatch_derp_frame(ml_relay_t *r, uint8_t frame_type,
                                 uint8_t *src_key, uint8_t *payload, size_t payload_len) {
    switch (frame_type) {
    case DERP_FRAME_RECV_PACKET:
        if (payload) {
            r->diag_pkts++; /* esphome-tailcat */
            if (ml_diag_on) { /* esphome-tailcat */
                const char *kind = diag_packet_kind(payload, payload_len, r->id == ML_RELAY_TAILCAT);
                if (kind) ML_DIAG("%s relay: %s from %02x%02x%02x%02x (%d bytes)", /* esphome-tailcat */
                                  diag_relay_name(r), kind, ML_DIAG_K4(src_key), (int)payload_len);
            }
            ESP_LOGD(TAG, "DERP RecvPacket: %d bytes from %02x%02x%02x%02x, hdr=%02x",
                     (int)payload_len,
                     src_key[0], src_key[1], src_key[2], src_key[3],
                     payload_len > 0 ? payload[0] : 0xFF);
            route_derp_packet(r, payload, payload_len, src_key);
            return;  /* payload ownership transferred */
        }
        break;

    case DERP_FRAME_KEEP_ALIVE:
        r->diag_other++; /* esphome-tailcat */
        ESP_LOGD(TAG, "DERP KeepAlive received");
        break;

    case DERP_FRAME_PING:
        /* Echo ping data back as PONG directly (single-threaded, safe to write) */
        r->diag_other++; /* esphome-tailcat */
        if (payload && payload_len > 0) {
            ESP_LOGD(TAG, "DERP PING received, sending PONG");
            derp_write_frame(r, DERP_FRAME_PONG, payload, payload_len);
        }
        break;

    case DERP_FRAME_PONG:
        r->diag_other++; /* esphome-tailcat */
        ESP_LOGD(TAG, "DERP PONG received");
        break;

    case DERP_FRAME_PEER_GONE:
        r->diag_other++; /* esphome-tailcat */
        if (payload && payload_len >= 32) {
            ML_DIAG("%s relay: peer %02x%02x%02x%02x is not connected to the relay (reason %d)", /* esphome-tailcat */
                    diag_relay_name(r), ML_DIAG_K4(payload), payload_len > 32 ? payload[32] : 0);
            ESP_LOGD(TAG, "DERP PeerGone: %02x%02x%02x%02x (len=%d)",
                     payload[0], payload[1], payload[2], payload[3],
                     (int)payload_len);
        }
        break;

    default:
        r->diag_other++; /* esphome-tailcat */
        ESP_LOGD(TAG, "DERP frame type 0x%02x ignored (%d bytes)",
                 frame_type, (int)payload_len);
        break;
    }

    if (payload) free(payload);
}

/**
 * Try to read one DERP frame.
 * SO_RCVTIMEO on the socket bounds each read, so ssl_read never blocks
 * indefinitely (timeout surfaces as WANT_READ from the blocking-recv BIO).
 * Returns: 1 = frame read and dispatched, 0 = timeout (no data), <0 = error
 */
static int poll_derp_read(ml_relay_t *r) {
    if (!r->conn->connected || r->conn->sockfd < 0) return -1;

    /* Read 5-byte frame header.
     * SO_RCVTIMEO=100ms ensures read() returns within 100ms if no data. */
    uint8_t header[5];
    int n = mbedtls_ssl_read(&r->conn->ssl, header, 5);
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
        n == MBEDTLS_ERR_SSL_TIMEOUT) {
        return 0;  /* No data available / timeout */
    }
    if (n <= 0) {
        ESP_LOGW(TAG, "DERP header read returned %d (0x%04x)", n, n < 0 ? -n : 0);
        return n;
    }
    if (n < 5) {
        /* ssl_read returns at most the rest of the current TLS record, and
         * a relay may split a frame header across records. Finish it; the
         * stream is only misaligned if the rest never arrives. Same 5 s
         * as the payload: the next record can be slow on the AT bridge. */
        if (derp_tls_read_all(r, header + n, 5 - n, 5000) < 0) {
            ESP_LOGW(TAG, "DERP partial header: got %d of 5 bytes", n);
            return -1;
        }
    }

    uint8_t frame_type = header[0];
    uint32_t len = (header[1] << 24) | (header[2] << 16) | (header[3] << 8) | header[4];

    uint8_t src_key[32] = {0};
    uint8_t *payload = NULL;
    size_t payload_len = 0;

    if (len == 0) {
        dispatch_derp_frame(r, frame_type, src_key, NULL, 0);
        return 1;
    }

    if (len > 65536) {
        ESP_LOGW(TAG, "DERP frame too large: %lu", (unsigned long)len);
        return -1;
    }

    /* esphome-tailcat: a relayed packet larger than any WireGuard packet microlink takes is
     * read into a small buffer and dropped, rather than given a buffer of its full size: any
     * peer can send one through the relay. The stream stays aligned. */
    if (frame_type == DERP_FRAME_RECV_PACKET && len > 32 + ML_DERP_MAX_FRAME) {
        uint8_t sink[256];
        uint32_t left = len;
        uint64_t drain_start = ml_get_time_ms();
        while (left > 0) {
            if (ml_get_time_ms() - drain_start > 5000) {
                ESP_LOGW(TAG, "DERP oversized frame: timeout with %lu bytes left", (unsigned long)left);
                return -1;
            }
            n = mbedtls_ssl_read(&r->conn->ssl, sink, left < sizeof(sink) ? left : sizeof(sink));
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
                n == MBEDTLS_ERR_SSL_TIMEOUT) {
                vTaskDelay(pdMS_TO_TICKS(5));
                continue;
            }
            if (n <= 0) return -1;
            left -= (uint32_t)n;
        }
        r->diag_dropped++; /* esphome-tailcat */
        ESP_LOGW(TAG, "Dropped a relayed packet of %lu bytes (too large)", (unsigned long)len);
        return 1;
    }

    /* Read frame payload - we already got the header so payload should follow.
     * Use longer timeout (2s) since we KNOW data is coming. */
    uint8_t *buf = ml_psram_malloc(len);
    if (!buf) return -1;

    size_t total_read = 0;
    uint64_t payload_start = ml_get_time_ms();
    while (total_read < len) {
        /* Safety timeout: 5 seconds for payload */
        if (ml_get_time_ms() - payload_start > 5000) {
            ESP_LOGW(TAG, "DERP payload timeout at %d/%lu bytes",
                     (int)total_read, (unsigned long)len);
            free(buf);
            return -1;
        }
        n = mbedtls_ssl_read(&r->conn->ssl, buf + total_read, len - total_read);
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
            n == MBEDTLS_ERR_SSL_TIMEOUT) {
            vTaskDelay(pdMS_TO_TICKS(5));
            continue;
        }
        if (n <= 0) {
            ESP_LOGW(TAG, "DERP payload read error: %d (0x%04x) at %d/%lu bytes",
                     n, n < 0 ? -n : 0, (int)total_read, (unsigned long)len);
            free(buf);
            return n;
        }
        total_read += n;
    }

    /* For RecvPacket (0x05): first 32 bytes are sender's public key */
    if (frame_type == DERP_FRAME_RECV_PACKET && len <= 32) {
        /* Too short to carry a source key + payload: drop rather than route
         * it with an all-zero source key. */
        r->diag_dropped++; /* esphome-tailcat */
        free(buf);
        return 1;
    }
    if (frame_type == DERP_FRAME_RECV_PACKET) {
        memcpy(src_key, buf, 32);
        payload = malloc(len - 32);
        if (payload) {
            memcpy(payload, buf + 32, len - 32);
            payload_len = len - 32;
        }
        free(buf);
    } else {
        payload = buf;
        payload_len = len;
    }

    dispatch_derp_frame(r, frame_type, src_key, payload, payload_len);
    return 1;
}

/* ============================================================================
 * DERP TX Queue Processing
 * ========================================================================== */

/* ============================================================================
 * Idle waiting (no fixed-interval polling)
 *
 * The DERP I/O task used to spin with vTaskDelay(1) (~1000 wakeups/s while
 * idle), which also kept the chip out of light sleep. It now blocks in
 * select() on the DERP socket plus an eventfd that ml_derp_queue_send()
 * signals, so it wakes for incoming data, outgoing packets, or a periodic
 * timeout. The AT-socket bridge has no real fd: there it waits on the TX
 * queue with a short timeout (incoming data is polled at that rate).
 * Approach after TailTiny's idle work (Asimmimx/tailtiny 6335e77, bfa95f3).
 * ========================================================================== */

#define DERP_IDLE_WAIT_MS     250   /* upper bound: keepalives/reconnects are slower */
#define DERP_AT_POLL_MS       20

static void derp_wake(ml_relay_t *r) {
    int fd = *r->wake_fd;
    if (fd >= 0) {
        uint64_t one = 1;
        (void)write(fd, &one, sizeof(one));
    }
}

static void derp_wake_init(ml_relay_t *r) {
    if (*r->wake_fd >= 0) return;
    esp_vfs_eventfd_config_t cfg = ESP_VFS_EVENTD_CONFIG_DEFAULT();
    esp_err_t err = esp_vfs_eventfd_register(&cfg);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {   /* INVALID_STATE: already registered */
        ESP_LOGW(TAG, "eventfd unavailable (%s); DERP task will poll", esp_err_to_name(err));
        return;
    }
    int fd = eventfd(0, 0);
    if (fd < 0) {
        ESP_LOGW(TAG, "eventfd() failed (errno %d); DERP task will poll", errno);
        return;
    }
    *r->wake_fd = fd;
}

static void derp_idle_wait(ml_relay_t *r) {
    if (uxQueueMessagesWaiting(r->tx_queue) > 0) return;
    if (r->conn->connected && mbedtls_ssl_get_bytes_avail(&r->conn->ssl) > 0) return;

    int sock = r->conn->sockfd;
    int wfd = *r->wake_fd;
    if (sock >= 0 && wfd >= 0 && !ml_at_socket_is_at_fd(sock)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        FD_SET(wfd, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = DERP_IDLE_WAIT_MS * 1000 };
        int n = select((sock > wfd ? sock : wfd) + 1, &rfds, NULL, NULL, &tv);
        if (n > 0 && FD_ISSET(wfd, &rfds)) {
            uint64_t v;
            (void)read(wfd, &v, sizeof(v));
        } else if (n < 0) {
            vTaskDelay(pdMS_TO_TICKS(10));   /* never spin on a select error */
        }
    } else {
        ml_derp_tx_item_t peek;
        (void)xQueuePeek(r->tx_queue, &peek, pdMS_TO_TICKS(DERP_AT_POLL_MS));
    }
}

/* esphome-tailcat: the relay is chosen by the destination key (ml_relay_for_key). */
esp_err_t ml_derp_queue_send(microlink_t *ml, const uint8_t *dest_key,
                              const uint8_t *data, size_t len) {
    return ml_relay_queue_send(ml ? ml_relay_for_key(ml, dest_key) : NULL, dest_key, data, len);
}

/* Queue a packet for DERP TX with backpressure */
esp_err_t ml_relay_queue_send(ml_relay_t *r, const uint8_t *dest_key,
                               const uint8_t *data, size_t len) {
    if (!r || !dest_key || !data || len == 0) return ESP_ERR_INVALID_ARG;

    uint8_t *pkt_data = malloc(len);
    if (!pkt_data) return ESP_ERR_NO_MEM;
    memcpy(pkt_data, data, len);

    ml_derp_tx_item_t item = {
        .data = pkt_data,
        .len = len,
        .frame_type = DERP_FRAME_SEND_PACKET,
    };
    memcpy(item.dest_pubkey, dest_key, 32);

    /* WG handshake packets (type 1=init, 2=response) get priority — front of queue.
     * This ensures handshake responses aren't delayed behind DISCO pings. */
    bool is_wg_handshake = (len >= 4 && (data[0] == 0x01 || data[0] == 0x02));

    /* Try to send to queue */
    if ((is_wg_handshake ? xQueueSendToFront(r->tx_queue, &item, 0)
                         : xQueueSend(r->tx_queue, &item, 0)) == pdTRUE) {
        derp_wake(r);
        return ESP_OK;
    }

    /* Queue full - backpressure: drop oldest, retry up to 3 times */
    for (int i = 0; i < 3; i++) {
        ml_derp_tx_item_t dropped;
        if (xQueueReceive(r->tx_queue, &dropped, 0) == pdTRUE) {
            free(dropped.data);  /* Drop oldest */
        }
        if (xQueueSend(r->tx_queue, &item, 0) == pdTRUE) {
            derp_wake(r);
            return ESP_OK;
        }
    }

    /* Still full after 3 attempts, drop new packet */
    free(pkt_data);
    return ESP_ERR_TIMEOUT;
}

/* ============================================================================
 * Unified DERP I/O Task
 * ========================================================================== */

void ml_derp_tx_task(void *arg) {
    ml_relay_io_task(&((microlink_t *)arg)->derp_relay);   /* esphome-tailcat */
}

/* esphome-tailcat: one relay's I/O task (the tailnet's, or Tailcat's). */
void ml_relay_io_task(void *arg) {
    ml_relay_t *r = (ml_relay_t *)arg;
    microlink_t *ml = r->ml;
    ESP_LOGI(TAG, "DERP I/O task started (Core %d)", xPortGetCoreID());
    derp_wake_init(r);

    uint32_t frames_rx = 0;
    uint32_t frames_tx = 0;
    uint64_t last_status_ms = 0;
    uint32_t loop_count = 0;
    uint64_t last_heartbeat_ms = 0;
    uint64_t connected_since_ms = 0;
    bool verbose_phase = false;  /* verbose logging for first 15s after connect */
    uint64_t diag_last_ms = 0;   /* esphome-tailcat: last diagnostics summary */
    uint64_t probe_sent_ms = 0;  /* esphome-tailcat: quiet-link ping, 0 = none outstanding */

    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
        loop_count++;
        uint64_t loop_start = ml_get_time_ms();

        /* Unconditional heartbeat - proves task is alive */
        if (loop_start - last_heartbeat_ms > 5000) {
            ESP_LOGD(TAG, "HEARTBEAT: loop=%lu conn=%d rx=%lu tx=%lu stack_free=%lu",
                     (unsigned long)loop_count, r->conn->connected,
                     (unsigned long)frames_rx, (unsigned long)frames_tx,
                     (unsigned long)uxTaskGetStackHighWaterMark(NULL));
            last_heartbeat_ms = loop_start;
        }

        /* ---- Periodic status logging (always, even when disconnected) ---- */
        {
            uint64_t now_ms = loop_start;
            if (now_ms - last_status_ms > 10000) {
                ESP_LOGD(TAG, "DERP status: connected=%d fd=%d rx=%lu tx=%lu loops=%lu",
                         r->conn->connected, r->conn->sockfd,
                         (unsigned long)frames_rx, (unsigned long)frames_tx,
                         (unsigned long)loop_count);
                last_status_ms = now_ms;
            }
        }

        /* esphome-tailcat: a summary each minute while the diagnostics log is on */
        if (ml_diag_on && loop_start - diag_last_ms >= 60000) {
            diag_last_ms = loop_start;
            if (r->conn->connected) {
                ML_DIAG("%s relay: up, last frame %lus ago; since start received %lu packets, " /* esphome-tailcat */
                        "%lu other frames, %lu dropped; sent %lu", diag_relay_name(r),
                        (unsigned long)((loop_start - r->conn->last_recv_ms) / 1000),
                        (unsigned long)r->diag_pkts, (unsigned long)r->diag_other,
                        (unsigned long)r->diag_dropped, (unsigned long)frames_tx);
            } else {
                ML_DIAG("%s relay: not connected", diag_relay_name(r)); /* esphome-tailcat */
            }
        }

        /* esphome-tailcat: a relay sends a keepalive at least once a minute, so a link with
         * nothing received for longer is pinged, and replaced if the ping gets no answer. Without
         * this a connection the network has dropped (a NAT entry timed out, a mobile link moved)
         * stays "connected" here and every relayed packet is lost until a send happens to fail. */
        if (r->conn->connected) {
            if (probe_sent_ms != 0 && r->conn->last_recv_ms >= probe_sent_ms) {
                probe_sent_ms = 0;   /* something arrived: the link is alive */
            }
            if (probe_sent_ms == 0 && loop_start - r->conn->last_recv_ms >= ML_RELAY_QUIET_MS) {
                uint8_t ping[8];
                esp_fill_random(ping, sizeof(ping));
                probe_sent_ms = loop_start;
                ML_DIAG("%s relay: nothing received for %lus, checking the link", diag_relay_name(r), /* esphome-tailcat */
                        (unsigned long)((loop_start - r->conn->last_recv_ms) / 1000));
                if (derp_write_frame(r, DERP_FRAME_PING, ping, sizeof(ping)) < 0) {
                    ESP_LOGW(TAG, "DERP write failed");
                    ML_DIAG("%s relay: send failed, reconnecting", diag_relay_name(r)); /* esphome-tailcat */
                    r->conn->connected = false;
                    xEventGroupSetBits(r->events, ML_EVT_DERP_RECONNECT);
                }
            } else if (probe_sent_ms != 0 && loop_start - probe_sent_ms >= ML_RELAY_PROBE_WAIT_MS) {
                ESP_LOGW(TAG, "%s relay: no answer for %lus, reconnecting", diag_relay_name(r),
                         (unsigned long)((loop_start - r->conn->last_recv_ms) / 1000));
                ML_DIAG("%s relay: link is dead (no answer to a ping), reconnecting", diag_relay_name(r)); /* esphome-tailcat */
                probe_sent_ms = 0;
                r->conn->connected = false;
                xEventGroupSetBits(r->events, ML_EVT_DERP_RECONNECT);
            }
        } else {
            probe_sent_ms = 0;
        }

        /* ---- Handle DERP connect request from coord task ---- */
        {
            EventBits_t bits = xEventGroupGetBits(r->events);
            /* Always consume a connect request. One that arrives while we
             * are connected (or reconnecting) is already satisfied; left
             * set, it would fire after the next read/write error and run a
             * connect over the failed, not yet freed session. A pending
             * RECONNECT does the full disconnect + connect itself. */
            if (bits & ML_EVT_DERP_CONNECT_REQ) {
                xEventGroupClearBits(r->events, ML_EVT_DERP_CONNECT_REQ);
            }
            if ((bits & ML_EVT_DERP_CONNECT_REQ) && !r->conn->connected &&
                !(bits & ML_EVT_DERP_RECONNECT)) {
                /* Retry up to 3 times with 2s backoff */
                for (int attempt = 0; attempt < 3 && !r->conn->connected; attempt++) {
                    if (attempt > 0) {
                        ESP_LOGW(TAG, "DERP connect retry %d/3 in 2s...", attempt + 1);
                        vTaskDelay(pdMS_TO_TICKS(2000));
                    } else {
                        ESP_LOGI(TAG, "DERP connect requested, connecting from I/O task");
                    }
                    /* Each attempt can cost a DNS timeout plus a 20 s TLS
                     * handshake; don't start one that stop will discard. */
                    if (ml_shutdown_requested(ml)) break;
                    if (relay_connect(r) == ESP_OK) {
                        connected_since_ms = ml_get_time_ms();
                        verbose_phase = true;
                        break;
                    }
                    ESP_LOGW(TAG, "DERP connect attempt %d failed", attempt + 1);
                }
            }
            if (bits & ML_EVT_DERP_RECONNECT) {
                xEventGroupClearBits(r->events, ML_EVT_DERP_RECONNECT);
                ESP_LOGW(TAG, "DERP reconnect requested (was %s)",
                         r->conn->connected ? "connected" : "disconnected");
                ml_relay_disconnect(r);
                verbose_phase = false;
                /* Auto-reconnect after disconnect */
                vTaskDelay(pdMS_TO_TICKS(1000));
                for (int attempt = 0; attempt < 3 && !r->conn->connected; attempt++) {
                    if (attempt > 0) {
                        ESP_LOGW(TAG, "DERP reconnect retry %d/3 in 2s...", attempt + 1);
                        vTaskDelay(pdMS_TO_TICKS(2000));
                    }
                    if (ml_shutdown_requested(ml)) break;
                    if (relay_connect(r) == ESP_OK) {
                        connected_since_ms = ml_get_time_ms();
                        verbose_phase = true;
                        break;
                    }
                    ESP_LOGW(TAG, "DERP reconnect attempt %d failed", attempt + 1);
                }
            }
        }

        /* esphome-tailcat: per-relay housekeeping (Tailcat's; NULL for the tailnet). */
        if (r->tick) r->tick(r);

        /* Disable verbose logging after 15s */
        if (verbose_phase && ml_get_time_ms() - connected_since_ms > 15000) {
            verbose_phase = false;
        }

        if (!r->conn->connected) {
            /* Not connected - just wait and check again */
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        /* ---- Phase 1: Drain TX queue FIRST (prioritize outgoing) ---- */
        {
            for (int tx_count = 0; tx_count < 8; tx_count++) {
                ml_derp_tx_item_t item;
                if (xQueueReceive(r->tx_queue, &item, 0) != pdTRUE) {
                    break;
                }
                if (!r->conn->connected) {
                    free(item.data);
                    continue;
                }
                int ret;
                if (item.frame_type == DERP_FRAME_SEND_PACKET) {
                    ESP_LOGD(TAG, "DERP TX: SendPacket %d bytes, dest=%02x%02x%02x%02x, hdr=%02x",
                             (int)item.len, item.dest_pubkey[0], item.dest_pubkey[1],
                             item.dest_pubkey[2], item.dest_pubkey[3],
                             item.data[0]);
                    ret = derp_send_packet(r, item.dest_pubkey, item.data, item.len);
                } else {
                    ret = derp_write_frame(r, item.frame_type, item.data, item.len);
                }
                if (ret < 0) {
                    ESP_LOGW(TAG, "DERP write failed");
                    ML_DIAG("%s relay: send failed, reconnecting", diag_relay_name(r)); /* esphome-tailcat */
                    r->conn->connected = false;
                    xEventGroupSetBits(r->events, ML_EVT_DERP_RECONNECT);
                } else {
                    frames_tx++;
                }
                free(item.data);
            }
        }

        if (!r->conn->connected) continue;

        /* ---- Phase 2: Poll for incoming DERP frames ---- */
        {
            int burst;
            for (burst = 0; burst < 4; burst++) {
                int ret = poll_derp_read(r);
                if (ret > 0) {
                    frames_rx++;
                    r->conn->last_recv_ms = ml_get_time_ms();
                } else if (ret == 0) {
                    break;  /* No more data / timeout */
                } else {
                    ESP_LOGW(TAG, "DERP read error: %d", ret);
                    ML_DIAG("%s relay: read failed (%d), reconnecting", diag_relay_name(r), ret); /* esphome-tailcat */
                    r->conn->connected = false;
                    xEventGroupSetBits(r->events, ML_EVT_DERP_RECONNECT);
                    break;
                }
            }
        }

        /* Block until there is work (incoming data, queued TX) or a timeout */
        derp_idle_wait(r);
    }

    /* Release the TLS session, the socket and any packets still queued for
     * TX. Nobody else may: the connection is owned by this task. */
    ML_HEAP_TRACE("derp_tx: exit begin");
    ml_relay_disconnect(r);
    ML_HEAP_TRACE("derp_tx: TLS + socket freed");

    ESP_LOGI(TAG, "DERP I/O task exiting");
    ml_task_exit(ml, r->task_bit);
}

/* esphome-tailcat: fill a relay. The tailnet's is ml->derp_relay (microlink_init), on
 * ml->derp, ml->derp_tx_queue, ml->derp_wake_fd, ml->events and the node key. */
void ml_relay_init(ml_relay_t *r, microlink_t *ml, uint8_t id, ml_derp_conn_t *conn,
                   QueueHandle_t tx_queue, EventGroupHandle_t events, int *wake_fd,
                   uint32_t task_bit, const uint8_t *node_public, const uint8_t *node_private) {
    r->ml = ml;
    r->conn = conn;
    r->tx_queue = tx_queue;
    r->events = events;
    r->wake_fd = wake_fd;
    r->task_bit = task_bit;
    r->node_public = node_public;
    r->node_private = node_private;
    r->id = id;
    r->tick = NULL;
}

/* ============================================================================
 * DERP Connection Management (called from coord task)
 * ========================================================================== */

esp_err_t ml_derp_connect(microlink_t *ml) {
    return relay_connect(&ml->derp_relay);   /* esphome-tailcat */
}

static esp_err_t relay_connect(ml_relay_t *r) {
    microlink_t *ml = r->ml;
    /* A failed session is only marked (connected=false) by the read/write
     * error paths. Free it before the TLS contexts and sockfd below are
     * re-initialised, or its TLS buffers and lwIP socket leak. */
    if (r->conn->sockfd >= 0) {
        ESP_LOGW(TAG, "DERP connect over an open session (fd=%d); closing it first",
                 r->conn->sockfd);
        ml_relay_disconnect(r);
    }

    /* Determine DERP host/port from DERPMap with node failover.
     * Always start from node 0 (the first/preferred node in the DERPMap).
     * Only rotate to a different node after a SUCCESSFUL connection drops,
     * NOT on connection failure (to avoid bouncing between nodes). */
    const char *derp_host = ML_DERP_HOST;
    int derp_port = ML_DERP_PORT;
    /* Track the region actually used, for logging (differs from HomeDERP on fallback) */
    uint16_t derp_region_used = ml->derp_home_region ? ml->derp_home_region : ML_DERP_REGION;
    bool node_selected = false;

    /* esphome-tailcat: any relay but the tailnet's dials its own target, never the map. */
    if (r->id != ML_RELAY_TAILNET) {
        if (!ml_tailcat_relay_target(r, &derp_host, &derp_port)) return ESP_FAIL;
        derp_region_used = 0;
        node_selected = true;
    }

    if (!node_selected && ml->derp_region_count > 0 && ml->derp_home_region > 0) {
        for (int i = 0; i < ml->derp_region_count; i++) {
            if (ml->derp_regions[i].region_id == ml->derp_home_region) {
                /* Always use the first non-stun-only node (preferred node).
                 * This ensures we connect to the same node as most peers. */
                for (int attempt = 0; attempt < ml->derp_regions[i].node_count; attempt++) {
                    if (!ml->derp_regions[i].nodes[attempt].stun_only &&
                        ml->derp_regions[i].nodes[attempt].hostname[0]) {
                        derp_host = ml->derp_regions[i].nodes[attempt].hostname;
                        if (ml->derp_regions[i].nodes[attempt].derp_port > 0) {
                            derp_port = ml->derp_regions[i].nodes[attempt].derp_port;
                        }
                        node_selected = true;
                        break;
                    }
                }
                break;
            }
        }
    }

    /* Fallback for when HomeDERP is not present in the DERPMap.
     * With headscale-based controllers (e.g. ZTL), HomeDERP may still point
     * at an official Tailscale region (e.g. 9) while the DERPMap only
     * contains their own region (e.g. 900). Falling back to the default
     * ML_DERP_HOST (official) in that case is a dead end — neither auth nor
     * TLS succeeds against the official DERP — so instead pick the first
     * usable node (not avoid, not stun-only, has a hostname) from the
     * DERPMap the controller handed out. In the normal official-Tailscale
     * case, HomeDERP is in the DERPMap so node_selected is set and this
     * branch is never taken; behavior is unchanged. */
    if (!node_selected && ml->derp_region_count > 0) {
        for (int i = 0; i < ml->derp_region_count && !node_selected; i++) {
            ml_derp_region_t *reg = &ml->derp_regions[i];
            if (reg->avoid) continue;
            for (int j = 0; j < reg->node_count; j++) {
                if (!reg->nodes[j].stun_only && reg->nodes[j].hostname[0]) {
                    derp_host = reg->nodes[j].hostname;
                    derp_port = (reg->nodes[j].derp_port > 0) ? reg->nodes[j].derp_port
                                                              : ML_DERP_PORT;
                    derp_region_used = reg->region_id;
                    node_selected = true;
                    ESP_LOGW(TAG, "Home DERP region %d not in DERPMap, falling back to region %d (%s)",
                             ml->derp_home_region, derp_region_used, derp_host);
                    break;
                }
            }
        }
    }

    int64_t t_derp_start = esp_timer_get_time();

    ESP_LOGI(TAG, "Connecting to DERP %s:%d (region %d)",
             derp_host, derp_port, derp_region_used);

    /* DNS resolve — accept IPv4 or IPv6 (carrier may be IPv6-only) */
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;
    char port_str[6];
    snprintf(port_str, sizeof(port_str), "%d", derp_port);

    if (ml_getaddrinfo(derp_host, port_str, &hints, &res) != 0 || !res) {
        ESP_LOGE(TAG, "DNS resolve failed for %s", derp_host);
        return ESP_FAIL;
    }

    if (ml_diag_on) { /* esphome-tailcat */
        if (res->ai_family == AF_INET) {
            const uint8_t *a = (const uint8_t *)&((const struct sockaddr_in *)res->ai_addr)->sin_addr;
            ML_DIAG("%s relay: connecting to %s (%d.%d.%d.%d) port %d", diag_relay_name(r), /* esphome-tailcat */
                    derp_host, a[0], a[1], a[2], a[3], derp_port);
        } else {
            ML_DIAG("%s relay: connecting to %s (IPv6) port %d", diag_relay_name(r), derp_host, derp_port); /* esphome-tailcat */
        }
    }

    int64_t t_derp_dns = esp_timer_get_time();
    ESP_LOGD(TAG, "[TIMING] DERP DNS: %ld ms", (long)((t_derp_dns - t_derp_start) / 1000));

    /* TCP connect — use address family from DNS result */
    int sock = ml_socket(res->ai_family, SOCK_STREAM, 0);
    if (sock < 0) {
        ml_freeaddrinfo(res);
        return ESP_FAIL;
    }

    /* Set connect timeout */
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    ml_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    ml_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (ml_connect(sock, res->ai_addr, res->ai_addrlen) < 0) {
        ESP_LOGE(TAG, "TCP connect failed: %d", errno);
        ml_close_sock(sock);
        ml_freeaddrinfo(res);
        return ESP_FAIL;
    }
    ml_freeaddrinfo(res);

    int64_t t_derp_tcp = esp_timer_get_time();
    ESP_LOGD(TAG, "[TIMING] DERP TCP connect: %ld ms", (long)((t_derp_tcp - t_derp_dns) / 1000));

    /* TLS setup */
    mbedtls_ssl_init(&r->conn->ssl);
    mbedtls_ssl_config_init(&r->conn->ssl_conf);
#if ML_TLS_LEGACY_RNG
    mbedtls_entropy_init(&r->conn->entropy);
    mbedtls_ctr_drbg_init(&r->conn->ctr_drbg);
#endif

    /* Always check the return values of the mbedTLS setup functions and
     * abort immediately on failure instead of proceeding to the handshake.
     * On failure (typically ALLOC_FAILED), mbedtls_ssl_setup resets
     * ssl->conf to NULL in its error label, so ignoring the error and
     * proceeding to the handshake trips the sanity check with
     * MBEDTLS_ERR_SSL_BAD_INPUT_DATA — misreported as "Bad input
     * parameters" when the real cause is out-of-memory. */
    int cfg_ret;
#if ML_TLS_LEGACY_RNG
    cfg_ret = mbedtls_ctr_drbg_seed(&r->conn->ctr_drbg, mbedtls_entropy_func,
                           &r->conn->entropy, NULL, 0);
    if (cfg_ret != 0) {
        ESP_LOGE(TAG, "ctr_drbg_seed failed: -0x%04x", -cfg_ret);
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }
#endif

    cfg_ret = mbedtls_ssl_config_defaults(&r->conn->ssl_conf,
                                 MBEDTLS_SSL_IS_CLIENT,
                                 MBEDTLS_SSL_TRANSPORT_STREAM,
                                 MBEDTLS_SSL_PRESET_DEFAULT);
    if (cfg_ret != 0) {
        ESP_LOGE(TAG, "ssl_config_defaults failed: -0x%04x", -cfg_ret);
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }
    /* esphome-tailcat: Tailcat's relay is always verified; the tailnet's as configured
     * (CONFIG_ML_DERP_VERIFY_CERT, and config.derp_tls_no_verify for an own DERP). */
#if CONFIG_ML_DERP_VERIFY_CERT
    const bool verify = r->id != ML_RELAY_TAILNET || !r->ml->config.derp_tls_no_verify;
#else
    const bool verify = r->id != ML_RELAY_TAILNET;
#endif
    if (verify) {
#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
        /* Verify the relay certificate against ESP-IDF's CA bundle; the host name
         * is checked via mbedtls_ssl_set_hostname() below. */
        mbedtls_ssl_conf_authmode(&r->conn->ssl_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        if (esp_crt_bundle_attach(&r->conn->ssl_conf) != ESP_OK) {
            ESP_LOGE(TAG, "TLS setup failed: could not attach the CA bundle");
            derp_tls_abort(r, sock);
            return ESP_FAIL;
        }
#else
        ESP_LOGE(TAG, "Relay %s needs a verified certificate, and the certificate bundle is off",
                 derp_host);
        derp_tls_abort(r, sock);
        return ESP_FAIL;
#endif
    } else {
        static bool s_warned;
        if (!s_warned) {
            s_warned = true;
            ESP_LOGW(TAG, "DERP TLS certificates are not verified (%s)",
#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE) && CONFIG_ML_DERP_VERIFY_CERT
                     "config.derp_tls_no_verify is set"
#elif defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
                     "CONFIG_ML_DERP_VERIFY_CERT=n"
#else
                     "CONFIG_MBEDTLS_CERTIFICATE_BUNDLE=n"
#endif
                     );
        }
        mbedtls_ssl_conf_authmode(&r->conn->ssl_conf, MBEDTLS_SSL_VERIFY_NONE);
    }
#if ML_TLS_LEGACY_RNG
    mbedtls_ssl_conf_rng(&r->conn->ssl_conf, mbedtls_ctr_drbg_random, &r->conn->ctr_drbg);
#endif
    /* Pin the DERP connection to TLS 1.2. When the DERP relay uses a
     * Let's Encrypt ECDSA certificate, the ESP-IDF mbedTLS TLS 1.3 path
     * cannot interpret the certificate's signature algorithm OID and fails
     * with "X509 - Signature algorithm (oid) is unsupported" (even with
     * authmode=VERIFY_NONE, TLS 1.3 cannot skip certificate processing).
     * DERP also accepts TLS 1.2, so pin to 1.2 to bypass the 1.3
     * certificate path. */
    mbedtls_ssl_conf_max_tls_version(&r->conn->ssl_conf, MBEDTLS_SSL_VERSION_TLS1_2);

    cfg_ret = mbedtls_ssl_setup(&r->conn->ssl, &r->conn->ssl_conf);
    if (cfg_ret != 0) {
        /* -0x7F00 (ALLOC_FAILED) means internal RAM exhaustion. To allocate
         * the ~20KB TLS I/O buffers from PSRAM instead, set
         * CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC=y. */
        ESP_LOGE(TAG, "mbedtls_ssl_setup failed: -0x%04x", -cfg_ret);
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }
    cfg_ret = mbedtls_ssl_set_hostname(&r->conn->ssl, derp_host);
    if (cfg_ret != 0) {
        ESP_LOGE(TAG, "ssl_set_hostname failed: -0x%04x", -cfg_ret);
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }
    /* Store socket fd BEFORE setting bio.
     * Use custom BIO callbacks that route through ml_read_sock/ml_write_sock,
     * which transparently support both lwIP and AT socket backends.
     * Timeout is handled via SO_RCVTIMEO. */
    r->conn->sockfd = sock;
    /* Pass a blocking recv as f_recv and set f_recv_timeout to NULL
     * (same scheme as the control plane; avoids the TLS 1.3 Bad input
     * data failure). */
    mbedtls_ssl_set_bio(&r->conn->ssl, &r->conn->sockfd,
                         ml_derp_bio_send, ml_derp_bio_recv, NULL);

    /* TLS handshake - socket has 10s SO_RCVTIMEO from connect phase; the
     * overall deadline stops a relay that accepts TCP and then stalls from
     * hanging this task forever. */
    int ret;
    const int64_t hs_deadline_us = esp_timer_get_time() + 20LL * 1000 * 1000;
    while ((ret = mbedtls_ssl_handshake(&r->conn->ssl)) != 0) {
        if ((ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) &&
            esp_timer_get_time() < hs_deadline_us && !ml_shutdown_requested(ml)) {
            continue;
        }
        char err_buf[128];
#if defined(MBEDTLS_ERROR_C)
        mbedtls_strerror(ret, err_buf, sizeof(err_buf));
#else
        /* CONFIG_MBEDTLS_ERROR_STRINGS=n: mbedTLS 4 has no strerror stub */
        snprintf(err_buf, sizeof(err_buf), "-0x%04x", (unsigned)-ret);
#endif
        ESP_LOGE(TAG, "TLS handshake failed: %s", err_buf);
        if (verify) {
        uint32_t vflags = mbedtls_ssl_get_verify_result(&r->conn->ssl);
        if (vflags != 0 && vflags != (uint32_t)-1) {
            char why[160];
            mbedtls_x509_crt_verify_info(why, sizeof(why), "", vflags);
            ESP_LOGE(TAG, "DERP certificate for %s not accepted: %s", derp_host, why);
        }
        }
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }

    int64_t t_derp_tls = esp_timer_get_time();
    ESP_LOGD(TAG, "[TIMING] DERP TLS handshake: %ld ms", (long)((t_derp_tls - t_derp_tcp) / 1000));
    ESP_LOGD(TAG, "TLS connected to DERP");

    /* HTTP Upgrade: GET /derp with Upgrade: DERP header */
    char upgrade_req[256];
    snprintf(upgrade_req, sizeof(upgrade_req),
             "GET /derp HTTP/1.1\r\n"
             "Host: %s\r\n"
             "Connection: Upgrade\r\n"
             "Upgrade: DERP\r\n"
             "\r\n",
             derp_host);

    ret = mbedtls_ssl_write(&r->conn->ssl, (const uint8_t *)upgrade_req, strlen(upgrade_req));
    if (ret < 0) {
        ESP_LOGE(TAG, "Failed to send HTTP upgrade");
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }

    /* Read HTTP response byte-by-byte until \r\n\r\n to avoid over-reading
     * into the DERP binary frame stream (matching v1 approach) */
    {
        uint8_t resp_buf[512];
        int resp_len = 0;
        bool found_end = false;
        uint64_t http_start = ml_get_time_ms();

        while (resp_len < (int)sizeof(resp_buf) - 1) {
            if (ml_get_time_ms() - http_start > DERP_CONNECT_TIMEOUT_MS) {
                ESP_LOGE(TAG, "HTTP upgrade response timeout");
                derp_tls_abort(r, sock);
                return ESP_FAIL;
            }

            ret = mbedtls_ssl_read(&r->conn->ssl, resp_buf + resp_len, 1);
            if (ret < 0) {
                if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                    ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                    vTaskDelay(pdMS_TO_TICKS(10));
                    continue;
                }
                ESP_LOGE(TAG, "HTTP upgrade read failed: -0x%04x", -ret);
                derp_tls_abort(r, sock);
                return ESP_FAIL;
            }
            if (ret == 0) {
                ESP_LOGE(TAG, "Connection closed during HTTP upgrade");
                derp_tls_abort(r, sock);
                return ESP_FAIL;
            }
            resp_len++;

            /* Check for \r\n\r\n */
            if (resp_len >= 4 &&
                resp_buf[resp_len - 4] == '\r' && resp_buf[resp_len - 3] == '\n' &&
                resp_buf[resp_len - 2] == '\r' && resp_buf[resp_len - 1] == '\n') {
                found_end = true;
                break;
            }
        }

        resp_buf[resp_len] = '\0';

        if (!found_end || strncmp((char *)resp_buf, "HTTP/1.1 101", 12) != 0) {
            ESP_LOGE(TAG, "DERP upgrade rejected: %.100s", resp_buf);
            derp_tls_abort(r, sock);
            return ESP_FAIL;
        }
        ESP_LOGD(TAG, "HTTP 101 Switching Protocols received");
    }

    /* Match v1 exactly: O_NONBLOCK + short SO_RCVTIMEO + SO_SNDTIMEO.
     * O_NONBLOCK ensures read()/write() never block indefinitely.
     * SO_RCVTIMEO provides 100ms polling rhythm for reads.
     * SO_SNDTIMEO prevents writes from blocking too long. */
    {
        int flags = ml_fcntl(sock, F_GETFL, 0);
        if (flags >= 0) {
            ml_fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        }
        struct timeval io_tv = { .tv_sec = 0, .tv_usec = 100000 };  /* 100ms */
        ml_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &io_tv, sizeof(io_tv));
        ml_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &io_tv, sizeof(io_tv));
    }

    /* ========================================================
     * DERP Handshake: ServerKey -> ClientInfo -> ServerInfo
     * ======================================================== */

    /* Step 1: Read ServerKey frame header using reliable read helper */
    uint8_t frame_type;
    uint32_t frame_len;
    esp_err_t err = derp_recv_frame_header(r, &frame_type, &frame_len, DERP_CONNECT_TIMEOUT_MS);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to read ServerKey frame header (err=%d)", err);
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }

    if (frame_type != DERP_FRAME_SERVER_KEY || frame_len < 40) {
        ESP_LOGE(TAG, "Expected ServerKey frame (0x01), got 0x%02x len=%lu",
                 frame_type, (unsigned long)frame_len);
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }

    /* Read and verify 8-byte magic */
    uint8_t magic[8];
    static const uint8_t DERP_MAGIC[8] = {0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91};
    if (derp_tls_read_all(r, magic, 8, DERP_CONNECT_TIMEOUT_MS) < 0) {
        ESP_LOGE(TAG, "Failed to read ServerKey magic");
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }

    if (memcmp(magic, DERP_MAGIC, 8) != 0) {
        ESP_LOGE(TAG, "Invalid DERP magic: %02x%02x%02x%02x%02x%02x%02x%02x",
                 magic[0], magic[1], magic[2], magic[3],
                 magic[4], magic[5], magic[6], magic[7]);
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }
    ESP_LOGD(TAG, "DERP magic verified");

    /* Read 32-byte server public key */
    uint8_t derp_server_key[32];
    if (derp_tls_read_all(r, derp_server_key, 32, DERP_CONNECT_TIMEOUT_MS) < 0) {
        ESP_LOGE(TAG, "Failed to read server key");
        derp_tls_abort(r, sock);
        return ESP_FAIL;
    }

    ESP_LOGD(TAG, "DERP server key received (first 8): %02x%02x%02x%02x%02x%02x%02x%02x",
             derp_server_key[0], derp_server_key[1], derp_server_key[2], derp_server_key[3],
             derp_server_key[4], derp_server_key[5], derp_server_key[6], derp_server_key[7]);

    /* Skip remaining bytes if frame_len > 40 */
    if (frame_len > 40) {
        uint8_t skip_buf[64];
        size_t remaining = frame_len - 40;
        while (remaining > 0) {
            size_t chunk = remaining > sizeof(skip_buf) ? sizeof(skip_buf) : remaining;
            if (derp_tls_read_all(r, skip_buf, chunk, DERP_CONNECT_TIMEOUT_MS) < 0) break;
            remaining -= chunk;
        }
    }

    /* Step 2: Send ClientInfo frame (type 0x02)
     * Payload: [our_nodekey(32)][nonce(24)][nacl_box(JSON)] */
    {
        const char *client_info_json = "{\"Version\":2,\"CanAckPings\":true,\"IsProber\":false}";
        size_t json_len = strlen(client_info_json);

        /* Generate random nonce */
        uint8_t nonce[NACL_BOX_NONCEBYTES];
        esp_fill_random(nonce, NACL_BOX_NONCEBYTES);

        /* Encrypt JSON with NaCl box: our WG private key -> DERP server public key */
        size_t ciphertext_len = json_len + NACL_BOX_MACBYTES;
        uint8_t *ciphertext = malloc(ciphertext_len);
        if (!ciphertext) {
            derp_tls_abort(r, sock);
            return ESP_FAIL;
        }

        if (nacl_box(ciphertext,
                     (const uint8_t *)client_info_json, json_len,
                     nonce,
                     derp_server_key,       /* recipient: DERP server */
                     r->node_private        /* sender: this relay's node key (esphome-tailcat) */
                     ) != 0) {
            ESP_LOGE(TAG, "NaCl box encrypt failed");
            free(ciphertext);
            derp_tls_abort(r, sock);
            return ESP_FAIL;
        }

        /* Build ClientInfo frame payload: nodekey(32) + nonce(24) + ciphertext */
        size_t ci_payload_len = 32 + NACL_BOX_NONCEBYTES + ciphertext_len;
        uint8_t *ci_payload = malloc(ci_payload_len);
        if (!ci_payload) {
            free(ciphertext);
            derp_tls_abort(r, sock);
            return ESP_FAIL;
        }

        memcpy(ci_payload, r->node_public, 32);
        memcpy(ci_payload + 32, nonce, NACL_BOX_NONCEBYTES);
        memcpy(ci_payload + 32 + NACL_BOX_NONCEBYTES, ciphertext, ciphertext_len);
        free(ciphertext);

        ESP_LOGD(TAG, "DERP ClientInfo node_key=%02x%02x%02x%02x%02x%02x%02x%02x",
                 r->node_public[0], r->node_public[1],
                 r->node_public[2], r->node_public[3],
                 r->node_public[4], r->node_public[5],
                 r->node_public[6], r->node_public[7]);

        /* Send ClientInfo frame */
        if (derp_write_frame(r, DERP_FRAME_CLIENT_INFO, ci_payload, ci_payload_len) < 0) {
            ESP_LOGE(TAG, "Failed to send ClientInfo");
            free(ci_payload);
            derp_tls_abort(r, sock);
            return ESP_FAIL;
        }
        free(ci_payload);

        ESP_LOGD(TAG, "ClientInfo sent");
    }

    /* Step 3: Read ServerInfo frame (type 0x03) */
    {
        uint8_t si_type;
        uint32_t si_len;
        err = derp_recv_frame_header(r, &si_type, &si_len, DERP_CONNECT_TIMEOUT_MS);
        if (err == ESP_OK && si_type == DERP_FRAME_SERVER_INFO && si_len > 0) {
            /* Read and discard ServerInfo payload */
            uint8_t *si_buf = malloc(si_len);
            if (si_buf) {
                derp_tls_read_all(r, si_buf, si_len, DERP_CONNECT_TIMEOUT_MS);
                free(si_buf);
            }
            ESP_LOGD(TAG, "ServerInfo received (discarded)");
        } else if (err != ESP_OK) {
            ESP_LOGW(TAG, "No ServerInfo frame (continuing anyway)");
        }
    }

    /* Send NotePreferred (type 0x07): this is our preferred DERP */
    {
        uint8_t preferred = 0x01;
        derp_write_frame(r, DERP_FRAME_NOTE_PREFERRED, &preferred, 1);
    }

    /* Switch socket to short timeout for data phase.
     * Long timeout was needed for TLS handshake, but polling must be fast.
     * conf_read_timeout is deliberately not called: recv uses the f_recv
     * (blocking) scheme, so only SO_RCVTIMEO takes effect (with
     * f_recv_timeout unused, conf_read_timeout would be a no-op; same
     * policy as the TLS 1.3 Bad input data workaround). */
    {
        struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };  /* 200ms */
        ml_setsockopt(r->conn->sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    r->conn->connected = true;
    r->conn->last_recv_ms = ml_get_time_ms();
    xEventGroupSetBits(r->events, ML_EVT_DERP_CONNECTED);
    ML_DIAG("%s relay: connected to %s (region %d), this unit's key %02x%02x%02x%02x", /* esphome-tailcat */
            diag_relay_name(r), derp_host, derp_region_used, ML_DIAG_K4(r->node_public));

    int64_t t_derp_done = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP total: %ld ms (DNS=%ld, TCP=%ld, TLS=%ld, proto=%ld)",
             (long)((t_derp_done - t_derp_start) / 1000),
             (long)((t_derp_dns - t_derp_start) / 1000),
             (long)((t_derp_tcp - t_derp_dns) / 1000),
             (long)((t_derp_tls - t_derp_tcp) / 1000),
             (long)((t_derp_done - t_derp_tls) / 1000));
    ESP_LOGI(TAG, "DERP handshake complete, connected");
    return ESP_OK;
}

void ml_derp_disconnect(microlink_t *ml) {
    ml_relay_disconnect(&ml->derp_relay);   /* esphome-tailcat */
}

void ml_relay_disconnect(ml_relay_t *r) {
    r->conn->connected = false;
    xEventGroupClearBits(r->events, ML_EVT_DERP_CONNECTED);

    if (r->conn->sockfd >= 0) {
        mbedtls_ssl_close_notify(&r->conn->ssl);
        mbedtls_ssl_free(&r->conn->ssl);
        mbedtls_ssl_config_free(&r->conn->ssl_conf);
#if ML_TLS_LEGACY_RNG
        mbedtls_ctr_drbg_free(&r->conn->ctr_drbg);
        mbedtls_entropy_free(&r->conn->entropy);
#endif
        ml_close_sock(r->conn->sockfd);
        r->conn->sockfd = -1;
    }

    /* Drain TX queue */
    ml_derp_tx_item_t item;
    while (xQueueReceive(r->tx_queue, &item, 0) == pdTRUE) {
        free(item.data);
    }

    ESP_LOGI(TAG, "DERP disconnected");
}

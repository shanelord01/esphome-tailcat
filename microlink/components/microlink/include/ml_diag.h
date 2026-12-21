/* esphome-tailcat: remote access diagnostics.
 *
 * A short line for each step of a connection: relays connecting, packets arriving on a relay
 * or directly (which peer, which path, what kind), and why one is ignored. Off unless the unit's
 * "VPN Detailed Log" switch is on, and then at most ML_DIAG_MAX_PER_SEC lines a second.
 *
 * The release firmware compiles out the VPN library's own INFO and DEBUG logging, so these lines
 * go to a sink the wrapper installs (the ESPHome logger) instead of ESP_LOG. Lines may carry IP
 * addresses and ports. Keys appear only as their first 4 bytes in hex. Never pass a private key,
 * pre-shared key, auth key or the Tailcat address. */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ML_DIAG_MAX_PER_SEC 20

typedef void (*ml_diag_sink_t)(const char *line);

extern volatile bool ml_diag_on;

void ml_diag_set_sink(ml_diag_sink_t sink);
void ml_diag_set_enabled(bool on);
void ml_diag_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Arguments are only evaluated when the log is on. */
#define ML_DIAG(...) do { if (ml_diag_on) ml_diag_printf(__VA_ARGS__); } while (0)

/* First 4 bytes of a key, for ML_DIAG's "%02x%02x%02x%02x". */
#define ML_DIAG_K4(k) (k)[0], (k)[1], (k)[2], (k)[3]

#ifdef __cplusplus
}
#endif

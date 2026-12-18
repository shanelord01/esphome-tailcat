# Where the code comes from, and what changed

`components/tailscale/` is copied from https://github.com/Csontikka/esphome-tailscale at release
v0.5.38, commit `aefca52d892d42d6f39018a3b3a05cec6e0824f6` (2026-12-06), MIT licensed
(`licenses/esphome-tailscale-LICENSE`). `components/tailscale/UPSTREAM_VERSION` holds that release.

The bundled libraries live in `microlink/`, where the component's `__init__.py` expects them
(`<repo>/microlink/components/microlink`):

| Library | Author | Licence |
| --- | --- | --- |
| microlink (Tailscale protocol client) | Cameron Malone | MIT, `microlink/LICENSE` |
| wireguard_lwip | Daniel Hope (floorsense.nz) | BSD 3-Clause, `microlink/components/microlink/components/wireguard_lwip/LICENSE` |
| X25519 | Cryptography Research, Inc. | MIT, `microlink/x25519-license.txt` |

Tailcat server mode follows Tailcat v0.8.0 by Tailscale Inc (BSD 3-Clause,
`licenses/tailcat-LICENSE`). `NOTICE.md` lists every third-party part.

"Tailscale" is a trademark of Tailscale Inc., and "WireGuard" of Jason A. Donenfeld. Neither
project is affiliated with or endorses this code.

## Changes made here

### Component (`components/tailscale/`)

- `__init__.py`: `disable_telemetry` defaults to `true` (upstream sends anonymous usage events to
  a Cloudflare Worker unless you turn it off). The telemetry sender, and the HTTP client it needs,
  is only compiled in with `disable_telemetry: false`.
- `__init__.py`, `tailscale.h`, `tailscale.cpp`: `auth_key` is optional. With no key in the YAML or
  saved on the device, the client does not start and the setup hint says to enter one. Saving a
  key (the `VPN Auth Key Override` text entity) starts it as before.
- `__init__.py`: `CONFIG_ML_ENABLE_CONFIG_HTTPD` is pinned off. That optional microlink HTTP server
  has unauthenticated POST endpoints (`/api/settings`, `/api/wifi`, `/api/restart`). It is already
  off by default and never started by this component, so it is not in the firmware.
- `__init__.py`: the PSRAM sdkconfig options (octal mode, 80 MHz) are only set when the YAML has no
  `psram:` block. With one (for example an ESP32-C5 with quad PSRAM), ESPHome's psram component
  configures it.
- `__init__.py`: the common-roots certificate bundle (Let's Encrypt, DigiCert and others) instead
  of every root, about 100 KB less flash. Tailscale's servers and the Tailcat relays use Let's
  Encrypt.
- `__init__.py`: the compile-time log level is WARN, not INFO, which keeps microlink's info
  strings out of flash. There is no per-tag runtime log level table, so the debug log switch only
  adds warnings.
- `tailscale.h`, `tailscale.cpp`: crash guard. If the device resets from a crash 3 times in a row
  within 10 minutes of the VPN starting, the VPN is not started again until Reconnect is pressed or
  it is switched on again. The count lives in RAM that survives a reset.
- `tailscale.h`: the VPN Enabled switch restores its state (upstream always started on).
- `__init__.py`, `tailscale.h`, `tailscale.cpp`: the optional `tailcat:` block (`allow` client node
  keys, `derp_host`, `derp_ipv4`, `derp_port`, `region_id`) that starts microlink in Tailcat mode.
  It cannot be combined with `auth_key`, `login_server`, `derp_region` or `netcheck_override`, and
  it sets `CONFIG_LWIP_HOOK_IP6_ROUTE_CUSTOM`. In this mode no auth key is needed, Reconnect
  restarts the instance (there is no control-plane client to rebind), and no `use_address` hint is
  given (there is no IPv4 tunnel address). Without `tailcat:` nothing changes.

### microlink

- `src/ml_coord.c`: the Noise message-2 body buffer is allocated at least 3 bytes. A 1-2 byte body
  after the HTTP headers was followed by a read of `3 - body_buf_len` bytes into the exact-size
  allocation (1-2 bytes written past the end). The bytes arrive before the Noise handshake is
  authenticated, over plain TCP on port 80 for Tailscale's own control plane, so anyone on the
  network path could send them. Worth reporting upstream.
- `src/ml_coord.c`, `fetch_server_pubkey()`: the control server's Noise key is only fetched for a
  custom `login_server` (Tailscale's own control plane uses the key built into `ml_noise.c`). For an
  `http://` login_server that fetch is plain HTTP, which anyone on the path could alter, so it now
  logs a warning. If the fetch is ever used for Tailscale's own host it goes over HTTPS on 443.
- `src/microlink.c` (and `ml_derp.c`, `ml_net_io.c`, `ml_coord.c`, `ml_wg_mgr.c`, `ml_peer_nvs.c`,
  `include/microlink_internal.h`): with PSRAM, the five task stacks (about 55 KB) and the larger
  queues are allocated there (`ml_task_create`, `ml_queue_create`). Upstream put them in internal
  RAM, more than a small chip has free next to Wi-Fi and Bluetooth. A task with its stack in PSRAM
  parks itself when it ends and `microlink_stop()` frees it (`vTaskDeleteWithCaps` on itself needs
  a helper task, and aborts without RAM for one). Flash writes from those tasks (the peer cache, a
  rotated node key) run on a short-lived helper task with an internal stack (`ml_flash_safe`),
  because the cache, and with it PSRAM, is off during a flash operation.
- Tailcat server mode (`microlink_config_t.tailcat`): new files `src/ml_tailcat.c`,
  `src/ml_tailcat_wire.c`, `include/ml_tailcat_wire.h` and the host test
  `test/tailcat_wire_test.c` (vectors from Tailcat v0.8.0's Go code). It hooks into `microlink.c`
  (no auth key needed in this mode, init and destroy), `ml_coord.c` (the coord task runs
  `ml_tailcat_coord_run` instead of the control-plane client) and `ml_wg_mgr.c`. The `ml_wg_mgr.c`
  changes are the meow handling, the pre-shared key and each client's IPv6 address on its
  WireGuard peer, the device's IPv6 tunnel address, IPv4 from the tunnel dropped before lwIP, and no
  peer cache in NVS. They also add a CallMeMaybe after every `meowed` to a returning client. A client
  keeps its disco key across runs and learns the device's UDP endpoints only from that message, so
  without it a restarted client stays on the relay.
  - The device's IPv6 address is written into the netif directly, not with
    `netif_ip6_addr_set_state()`. That call fires esp_netif's status callback, which would take
    the WireGuard device for an esp_netif.
  - Its IPv6 MTU (`mtu6`) is set with the IPv4 one, because this netif is not added with
    `netif_add()`.
  - Every new microlink path is behind `config.tailcat`, except that the WireGuard netif's teardown
    also clears the IPv6 route hook's netif (always NULL in Tailscale mode). The route hook itself
    is only compiled with `CONFIG_LWIP_HOOK_IP6_ROUTE_CUSTOM`.

### wireguard_lwip

- `src/wireguardif.c` (and `wireguard.h`, `wireguardif.h`): IPv6 through the tunnel. Upstream sent
  no IPv6 at all (no `output_ip6`) and accepted every inbound IPv6 packet from any peer, with its
  length read from the IPv4 Total Length field (bytes 2-3, in IPv6 part of the flow label).
  - Each peer can now be given one IPv6 tunnel address, an exact /128 (`wireguardif_set_peer_ip6`,
    which refuses link-local, loopback, multicast and an address another peer holds).
  - Inbound IPv6 is accepted only with that source address, a unicast destination and no ICMPv6
    Neighbour Discovery (types 133-137). Its length is the 40-byte header plus Payload Length, in
    32 bits.
  - `wireguardif_output_ip6` sends only to the peer that owns the destination. Multicast output
    (lwIP's router solicitations) is dropped quietly.
  - The address is kept out of `allowed_source_ips[]`, because in dual-stack lwIP `ip_addr_netcmp`
    never matches an IPv6 entry.
  - These changes apply in both modes. Tailscale peers are given no IPv6 address, so all their
    IPv6 is dropped here, and IDF's default IPv6 input hook already dropped it before. Worth
    offering upstream.
- `src/wireguardif.c`: a WireGuard cookie reply no longer moves the peer's endpoint (wireguard-go
  and the Linux kernel do not either). Anyone who sees our handshake initiation can forge one, and
  it would also have counted as proof that the direct path works, keeping traffic pointed at the
  forged address for 30 s. Worth reporting upstream.
- `src/wireguardif.c`: packets handed to microlink's UDP output are copied into PSRAM first, with
  internal RAM as the fallback, leaving internal RAM for Wi-Fi.

Most changes are marked with an `esphome-tailcat:` comment in the code. The IPv6 changes in
`wireguard.h` and `wireguardif.h`, and the PSRAM changes in `ml_derp.c` and `ml_net_io.c`, are not
marked, so diff those files against upstream. Everything else is unmodified, so a newer upstream
release can be diffed and merged.

## Updating from upstream

1. Diff the new esphome-tailscale release against the one in `UPSTREAM_VERSION`, and merge it
   file by file into `components/tailscale/` and `microlink/`.
2. Keep every change listed above. Search for `esphome-tailcat:` to find most of them in the code.
3. Run the host test and build both examples (see `CONTRIBUTING.md`).
4. Update `UPSTREAM_VERSION` and this file.

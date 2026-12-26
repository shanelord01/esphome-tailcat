# esphome-tailcat

Reach an ESPHome device from anywhere, with no account and no server of your own.

This ESPHome external component runs [Tailcat](https://tailcat.dev) on an ESP32. Tailcat is a
network pipe built on Tailscale's data plane (WireGuard encryption, NAT traversal and DERP
relays) without Tailscale's control plane. The device prints a `tc...` address once. A client
whose key is on the device's allow list runs `tailcat <address> 80` and is talking to the
device's web server, over a direct UDP WireGuard path when NAT traversal works and through a
public Tailcat relay when it doesn't.

The same component is also a full Tailscale client (join a tailnet with an auth key), based on
[esphome-tailscale](https://github.com/Csontikka/esphome-tailscale) and
[microlink](https://github.com/CamM2325/microlink). A device can run either, or both side by
side: Home Assistant reaches it over the tailnet while an app reaches it over Tailcat, each with
its own keys and relay.

> **Experimental.** Tailcat server mode works on the hardware listed under
> [Status](#status), but it is new. Expect rough edges,
> and please report what you find.

## Status

Tested on a Freenove ESP32-S3 (octal PSRAM). The first column is the build before the move to
CamM2325 microlink (ESPHome 2026.11.3, ESP-IDF 5.5.6, Tailcat v0.8.0 client on macOS). The second
is this base (ESPHome 2026.12.1, ESP-IDF 6.1.1), with the same Tailcat client.

| What | Before the move | This base |
| --- | --- | --- |
| Keys and pre-shared key kept in NVS, same address after a reflash | Works | Works |
| Relay region picked from the Tailcat map, kept across restarts | Works | Works |
| `tailcat <address> 80`, HTTP `GET /` | Works | Works, Tailcat alone and side by side with the tailnet |
| Direct path (`tailcat ping --until-direct`) between two networks on one site | Works, 50 to 110 ms against 150 to 350 ms through the relay | Works, 51 to 196 ms |
| A client key that is not on the allow list | Gets no answer | Gets no answer |
| Tailscale and Tailcat side by side: HTTP over the tailnet, `tailscale ping` direct | Works | Works |
| Tailnet ACL allowing only tcp 80: HTTP answers and ping gets no reply, also after the VPN switch is turned off and on | Not tested | Works |
| 35 minutes side by side: free memory steady, no restarts | Not tested | Works |
| Tailnet peers fill the peer table: a Tailcat client still gets a slot | Works | Works |
| `netcheck_override`: home relay moved from region 9 to Sydney (5) a few seconds after connecting, control connection stays up | Not recorded | Works |
| Task stacks, side by side with Tailcat: lowest free stack over two boots (4 and 10 minutes) | Not tested | `ml_coord` 3.5 KB of 12 KB, `ml_derp_tx` 9.4 KB of 14 KB, `ml_tc_relay` 9.4 KB of 14 KB, `ml_wg_mgr` 4.8 KB of 8 KB, `ml_net_io` 4.7 KB of 8 KB |
| Re-pair button: new region, new address, old address stops answering | Works | Works |
| Reset identity button: new keys, new address, tailnet unaffected | Works | Works |
| A saved auth key is ignored by a build without the `auth_key` text entity | Not tested | Works |
| Direct path from a phone on mobile data (carrier-grade NAT) | Not tested yet | Not tested yet |
| Other ESP32 chips | Not tested yet | Not tested yet |
| Boards without PSRAM | Not supported (Tailcat needs `psram:`) | Not supported |
| `login_server` (Headscale or another control server) | Not tested | Builds and is checked in code, not tested against a real server |

## Quick start (Tailcat)

1. Install the Tailcat client on your computer (see [tailcat.dev](https://tailcat.dev)) and make
   a persistent client key. It prints the public key to allow:

   ```bash
   tailcat genkey --client --key=client-default
   ```

2. Add the component to your device's YAML. A complete file is in
   [`examples/tailcat.yaml`](examples/tailcat.yaml).

   ```yaml
   external_components:
     - source: github://shanelord01/esphome-tailcat
       components: [tailscale]

   time:
     - platform: sntp
       id: tailscale_time

   psram:
     mode: octal

   tailscale:
     hostname: my-device
     # auth_key: !secret tailscale_auth_key   # optional: join a tailnet too
     tailcat:
       allow:
         - nodekey:4aa4...   # the public key from step 1
   ```

3. Flash the device and watch its serial console. Once it reaches the relay it prints:

   ```text
   [tailcat] address: tc...
   [tailcat] tunnel: fd7a:115c:a1e0:....
   ```

   The address goes to the ESP-IDF console only, never to the ESPHome log, the API or the web
   page, because it holds the device's pre-shared key. It is printed once per boot, and again
   whenever it changes (a new region or a reset identity).

4. Connect from the computer:

   ```bash
   printf 'GET / HTTP/1.0\r\n\r\n' | tailcat <address> 80
   ```

   or forward a local port and open it in a browser:

   ```bash
   tailcat forward <address> 8080:80
   ```

The component keeps the domain name `tailscale:`, so a YAML written for esphome-tailscale works
unchanged. Tailcat mode is the `tailcat:` block inside it.

## Configuration

In Tailscale mode the component takes the same options as esphome-tailscale (`auth_key`,
`login_server`, `derp_region` and the rest): see
[its README](https://github.com/Csontikka/esphome-tailscale#readme). The `tailcat:` block adds a
Tailcat server, alone or beside the tailnet when `auth_key` is set. It needs `psram:`.

| Option | Required | Default | What it does |
| --- | --- | --- | --- |
| `allow` | yes | | 1 to 16 client public keys, as `nodekey:<64 hex>` or bare hex. Only these clients get an answer. No key twice, and no more than `max_peers` minus one (one slot stays for the tailnet). |
| `region_id` | no | | Pins a region of `https://tailcat.dev/derpmap.json`. Without it the device picks the nearest region once, when its keys are made, and keeps it. |
| `derp_host` | no | | A relay of your own instead of the map: its host name (up to 63 characters), written into the address. It needs a publicly trusted TLS certificate. Not with `region_id`. |
| `derp_ipv4` | no | | With `derp_host`: the relay's IPv4 address, written into the address for clients. |
| `derp_port` | no | `443` | With `derp_host`: the relay's HTTPS port. |

In both modes, `wireguard_port` (1024 to 65535) sets the local UDP port for direct connections. Without
it each device derives its own port, from 49152 up, from its MAC address, so several devices behind one
router don't compete for the same port. Set it if a firewall rule or port forward needs a known port.

`login_server`, `derp_region` and `netcheck_override` are for the tailnet. Without `auth_key` they apply once a key is entered at run time (the `auth_key` text entity).

Differences from esphome-tailscale:

- A `login_server` with no scheme uses https. Plain `http://` still works but logs a warning: the
  control server's key is then fetched unauthenticated, so anyone on the path can take the auth
  key.
- The device enforces your tailnet's ACLs on what reaches it over the tailnet.
- No telemetry. `disable_telemetry` is accepted and ignored.

Entities for Tailcat:

| Platform | Key | What it does |
| --- | --- | --- |
| `binary_sensor` | `tailcat_connected` | On while the Tailcat relay is connected. |
| `text_sensor` | `tailcat_relay` | `ok`, `pending` (no region yet), `missing` (a pinned region left the map) or `unreachable` (not reached for an hour), with the region. |
| `button` | `tailcat_repair` | Moves to another region of the map. Keys and allow list stay, the address changes. Not with `region_id` or `derp_host`. |
| `button` | `tailcat_forget_identity` | New keys and a new address. Every client needs the new address. |

The `vpn_enabled` switch starts and stops both. Tailcat's relay always checks the relay's TLS
certificate: `derp_tls_verify` is for the tailnet's relays only.

### Remote access diagnostics

The `debug_log` switch also turns on a step-by-step log of remote access, under the tag
`vpn_diag` at INFO, so it reaches the web page's log and Home Assistant with the logger at INFO or
DEBUG:

```yaml
switch:
  - platform: tailscale
    debug_log:
      name: "VPN Detailed Log"

logger:
  task_log_buffer_size: 2048   # the default (768) holds about 6 lines and drops bursts
```

It logs each relay connect and reconnect, each disco, Tailcat join and WireGuard handshake packet
with the sender's key prefix and the path it came by (which relay, or the address and port of a
direct path), why a packet is ignored (unknown key, not on the allow list, a failed check), each
handshake result, and a summary of each relay connection every minute. At most 20 lines a second
are written, and a note says how many were left out. Lines carry IP addresses and ports, peer and
relay host names, and the first 4 bytes of public keys. Private keys, pre-shared keys, the auth key and the `tc...` address
are never logged. With the switch off nothing is formatted and nothing is written.

## How it works

The device is the Tailcat server. It generates a WireGuard node key, a disco key and a 32-byte
pre-shared key, keeps them in NVS, and encodes them with its relay region into the `tc...`
address. A client decodes the address, connects to the relay and sends a "meow" to the device.
If the client's key (as the relay authenticated it) is on the allow list, the device adds the
client as a WireGuard peer and answers. From then on it is WireGuard with Tailscale's NAT
traversal: disco pings, CallMeMaybe, and a move to a direct UDP path when one works.

Beside a tailnet, Tailcat keeps its own keys and its own relay connection, and the WireGuard
interface answers each handshake with the identity it was made for. Tailcat keeps working when
the tailnet does not (no route to the control server, an expired auth key). After a start it waits
up to 20 seconds for the tailnet first.

The relay region comes from `https://tailcat.dev/derpmap.json`. The device checks the map at
start and every 6 hours. If its region leaves the map it moves to the nearest other one, and the
address changes. If the region stays listed but cannot be reached for an hour, `tailcat_relay`
says `unreachable` and the re-pair button moves it.

Each relay connection is checked for silence. A relay sends a keepalive at least once a minute, so
when nothing has arrived for 75 s the device pings the relay, and reconnects if no answer comes
within 20 s. A connection the network dropped (a NAT entry that timed out, a mobile link that
moved) is replaced instead of losing every relayed packet until a send happens to fail. A write to
a relay may make no progress for up to 5 s before the connection is given up: on a lossy mobile
link a resent TCP segment often holds the send buffer full for over a second.
If the Tailcat relay cannot be reached after three tries, the device asks it to connect again
5 s later, then waits twice as long each time up to 60 s, until the connection is back.

Tailcat's tunnel is IPv6 only. The device gets `fd7a:115c:a1e0::/48` plus the first 10 bytes of
its key as its tunnel address, and each client gets the same from its own key. Details, and the
security model, are in [`docs/tailcat.md`](docs/tailcat.md).

## Memory

Tailcat alone on the ESP32-S3 above costs about 3.5 KB of internal RAM and about 128 KB of
PSRAM. Side by side with a tailnet it adds a second relay connection (TLS session and two
tasks): not measured separately yet.

## Limits

- The allow list is fixed in the YAML. There is no pairing flow and no way to add a client at
  run time.
- Moving to another region changes the address, and clients need the new one.
- The first region pick fetches the map over Wi-Fi or Ethernet, not over a cellular modem.
- Clients can reach the device only. IPv4 from the tunnel is dropped and IPv6 forwarding is off,
  so the tunnel is no way into the rest of the network or the tailnet.
- Beside a tailnet, the device enforces the tailnet's ACLs on new connections, UDP and pings to
  it, over IPv4. Nothing new gets in until the control server has sent its filter. Still set an API encryption key, an OTA password and a web server login, as the
  examples do. Tailnet peers reach the device only, not the LAN behind it.

## Contributing

Bug reports, test results on other boards, and pull requests are all welcome. See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for how to build, run the tests and find your way around the
code, and [`SECURITY.md`](SECURITY.md) to report a security problem privately.

## Licence and credits

MIT, see [`licenses/esphome-tailcat-LICENSE`](licenses/esphome-tailcat-LICENSE). This builds on other people's work, each under its own licence:
microlink by Cameron Malone (MIT), esphome-tailscale by Csontikka (MIT), wireguard_lwip by Daniel
Hope (BSD 3-Clause), X25519 code by Cryptography Research (MIT), and Tailcat's address and meow
formats from Tailscale Inc (BSD 3-Clause). [`NOTICE.md`](NOTICE.md) lists where each licence
lives.

"Tailscale" is a trademark of Tailscale Inc., and "WireGuard" of Jason A. Donenfeld. Neither
project is affiliated with or endorses this one.

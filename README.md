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
[microlink](https://github.com/CamM2325/microlink). Pick one mode per device.

> **Experimental.** Tailcat server mode works on the hardware listed under
> [Status](#status), but it is new. Expect rough edges,
> and please report what you find.

## Status

Tested on a Freenove ESP32-S3 (octal PSRAM) with ESPHome 2026.11.3, ESP-IDF 5.5.6 and the
Tailcat v0.8.0 client on macOS:

| What | Result |
| --- | --- |
| Key and pre-shared key kept in NVS, same address after a reflash | Works |
| Connects to a Tailcat public relay, address printed on the console | Works |
| `tailcat <address> 80`, HTTP `GET /` and a 61 KB file | Works |
| Direct path (`tailcat ping --until-direct`) between two networks on one site | Works, about 50 ms against 300-500 ms through the relay |
| A client key that is not on the allow list | Gets no answer |
| Direct path from a phone on mobile data (carrier-grade NAT) | Not tested yet |
| Other ESP32 chips, boards without PSRAM | Not tested yet |
| Tailscale and Tailcat at the same time | Not supported yet (see [Limits](#limits)) |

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

   tailscale:
     hostname: my-device
     tailcat:
       allow:
         - nodekey:4aa4...   # the public key from step 1
       # A relay from https://tailcat.dev/derpmap.json
       derp_host: tc302a.ipn.dev
       derp_ipv4: 208.111.39.38
       region_id: 302
   ```

3. Flash the device and watch its serial console. Once it reaches the relay it prints:

   ```text
   [tailcat] address: tc...
   [tailcat] tunnel: fd7a:115c:a1e0:....
   ```

   The address goes to the ESP-IDF console only, never to the ESPHome log, the API or the web
   page, because it holds the device's pre-shared key. It is printed once per boot.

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
[its README](https://github.com/Csontikka/esphome-tailscale#readme). In Tailcat mode the `tailcat:` block takes:

| Option | Required | Default | What it does |
| --- | --- | --- | --- |
| `allow` | yes | | 1 to 16 client public keys, as `nodekey:<64 hex>` or bare hex. Only these clients get an answer. No more than `max_peers`, and no key twice. |
| `derp_host` | yes | | The relay's host name (up to 63 characters), used for DNS and the TLS certificate check. |
| `derp_ipv4` | no | | The relay's IPv4 address, written into the address for clients. |
| `derp_port` | no | `443` | The relay's HTTPS port. |
| `region_id` | no | `900` | A local label for the relay on the device. It is not written into the address. |

`tailcat:` cannot be combined with `auth_key`, `login_server`, `derp_region` or
`netcheck_override`.

The `connected` binary sensor follows the relay connection, and the `vpn_enabled` switch starts
and stops the server. The relay's TLS certificate is checked unless you set
`derp_tls_verify: false`.

## How it works

The device is the Tailcat server. It generates a WireGuard node key, a disco key and a 32-byte
pre-shared key, keeps them in NVS, and encodes them with the relay into the `tc...` address. A
client decodes the address, connects to the relay and sends a "meow" to the device. If the
client's key (as the relay authenticated it) is on the allow list, the device adds the client as
a WireGuard peer and answers. From then on it is WireGuard with Tailscale's NAT traversal: disco
pings, CallMeMaybe, and a move to a direct UDP path when one works.

Tailcat's tunnel is IPv6 only. The device gets `fd7a:115c:a1e0::/48` plus the first 10 bytes of
its key as its tunnel address, and each client gets the same from its own key. Details, and the
security model, are in [`docs/tailcat.md`](docs/tailcat.md).

## Memory

On the ESP32-S3 above, a running Tailcat server costs about 3.5 KB of internal RAM and about
128 KB of PSRAM, with the largest free internal block unchanged. Most of microlink's buffers and
task stacks go into PSRAM when there is some.

## Limits

- Tailscale and Tailcat cannot run on one device at the same time yet. Both use
  `fd7a:115c:a1e0::/48`, and Tailcat mode reuses microlink's node key.
- The allow list is fixed in the YAML. There is no pairing flow and no way to add a client at
  run time.
- One relay is written into the address. If it goes away, the address changes when you change
  the relay.
- Clients can reach the device only. IPv4 from the tunnel is dropped and IPv6 forwarding is off,
  so the tunnel is no way into the rest of the network.

## Contributing

Bug reports, test results on other boards, and pull requests are all welcome. See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for how to build, run the tests and find your way around the
code, and [`SECURITY.md`](SECURITY.md) to report a security problem privately.

## Licence and credits

MIT, see [`LICENSE`](LICENSE). This builds on other people's work, each under its own licence:
microlink by Cameron Malone (MIT), esphome-tailscale by Csontikka (MIT), wireguard_lwip by Daniel
Hope (BSD 3-Clause), X25519 code by Cryptography Research (MIT), and Tailcat's address and meow
formats from Tailscale Inc (BSD 3-Clause). [`NOTICE.md`](NOTICE.md) lists where each licence
lives.

"Tailscale" is a trademark of Tailscale Inc., and "WireGuard" of Jason A. Donenfeld. Neither
project is affiliated with or endorses this one.

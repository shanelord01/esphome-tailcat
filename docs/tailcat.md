# Tailcat server mode

How the device acts as a Tailcat server, where each part lives in the code, and what protects
it. Read this before changing anything under `microlink/components/microlink/src/ml_tailcat*.c`
or the IPv6 parts of `wireguard_lwip`.

## The pieces

| File | What it does |
| --- | --- |
| `components/tailscale/__init__.py` | The `tailcat:` YAML block, its validation, and `CONFIG_LWIP_HOOK_IP6_ROUTE_CUSTOM`. |
| `components/tailscale/tailscale.cpp` | Passes the relay and allow list to microlink, and restarts the instance on Reconnect. |
| `src/ml_tailcat.c` | Pre-shared key in NVS, the address, the relay as the only DERP region, the allow-list check, client ID allocation, the IPv6 route hook, and the loop that replaces the control-plane client (STUN, relay state, keepalive). |
| `src/ml_tailcat_wire.c`, `include/ml_tailcat_wire.h` | Pure C, no ESP-IDF: the CBOR address encoder, base64url, the meow parser and the tunnel address for a key. |
| `src/ml_wg_mgr.c` | Meow handling (`tailcat_handle_meow`), the unit's IPv6 address on the WireGuard netif, each client's IPv6 address and the pre-shared key on its WireGuard peer. |
| `components/wireguard_lwip/src/wireguardif.c` | IPv6 through WireGuard: `output_ip6`, the inbound IPv6 filter, `wireguardif_set_peer_ip6`. |
| `test/tailcat_wire_test.c` | Host test against vectors from Tailcat v0.8.0's Go code. |

`src/` and `include/` are under `microlink/components/microlink/`.

Every Tailcat path in microlink is behind `config.tailcat`, so a device without the `tailcat:`
block behaves as before. The IPv6 changes in `wireguard_lwip` apply in both modes, but Tailscale
peers are given no IPv6 address, so their IPv6 is dropped as it was.

## The address

`tc` + base64url (no padding) of a CBOR map, field for field as Tailcat's `wire.go` writes it:

| Key | Value |
| --- | --- |
| `p` | the device's WireGuard public key (32 bytes) |
| `k` | the device's disco public key (32 bytes) |
| `q` | the pre-shared key (32 bytes) |
| `r` | one region with one node: host name `h`, IPv4 `4`, and the ports when they are not the defaults |

The address is printed with `printf` to the ESP-IDF console once per boot, after the first relay
connection. It never goes through `ESP_LOG`, so it stays out of the ESPHome log, the native API and
the web page. Treat it like a password: it holds the pre-shared key.

## Meow

A client sends `"meow" 0x01 <node key 32> <disco key 32>` to the device through the relay. The
device:

1. ignores it unless the relay-authenticated sender key (not the key inside the meow) is on the
   allow list, logging at most one line every 30 s.
2. adds the client as a microlink peer with a free ID in `100.127.0.0/16` (internal only, never on
   the wire), its keys, the pre-shared key and its IPv6 address, and sends a CallMeMaybe with its
   LAN and STUN endpoints.
3. answers `"meow" 0x02`.

A client that meows again (a restart) gets the same answer, followed by a fresh CallMeMaybe. Over
a cellular modem no CallMeMaybe is sent, because the device's endpoints are not reachable there. Tailcat
clients keep their disco key across runs, so without that CallMeMaybe a restarted client never
learns the device's UDP endpoints and stays on the relay.

## IPv6 in the tunnel

Tailcat's tunnel is IPv6 only, MTU 1280. Addresses are `fd7a:115c:a1e0::/48` followed by the first
10 bytes of the WireGuard public key.

- The device's address is written straight into slot 0 of the WireGuard netif and marked
  PREFERRED. `netif_ip6_addr_set_state()` must not be used here: it fires esp_netif's status
  callback, which takes `netif->state` (the WireGuard device) for an esp_netif and corrupts
  memory.
- The netif is spliced in by hand, not with `netif_add()`, so `mtu6` is set explicitly.
- `lwip_hook_ip6_route` sends anything for the /48 to the WireGuard netif, even while its link
  is down (no session yet). Falling back to the default route would send a reply out of Wi-Fi in
  clear text. `wireguardif_output_ip6` then encrypts it, starts a handshake or refuses it.
- Each WireGuard peer can hold one IPv6 address, an exact /128. Output goes only to the peer that
  owns the destination. Multicast output (lwIP's router solicitations) is dropped quietly.

## Security model

- **Who can connect.** Only clients whose key is in `allow`. The address alone is not enough, and
  a client that is not allowed gets no answer at all.
- **What a client can reach.** The device only. IPv4 from the tunnel is dropped before lwIP, the
  device has no IPv4 tunnel address, and IPv6 forwarding is off, so the tunnel does not lead into
  the LAN or to other clients.
- **Spoofing.** Inbound IPv6 is accepted only with the sending peer's own /128 as source, a
  unicast destination, and no ICMPv6 Neighbour Discovery (types 133-137). Two peers cannot hold
  the same address.
- **Keys at rest.** The node key, disco key and pre-shared key are in NVS. Turn on flash and NVS
  encryption if someone with the device in hand must not be able to read them.
- **Relay.** The relay's TLS certificate is checked against ESP-IDF's common CA bundle, unless
  `derp_tls_verify: false` is set. The relay
  sees who talks to whom and how much, never the content.

## Known gaps

- Tailscale and Tailcat cannot run together: both use the same /48 for the route hook, and
  Tailcat reuses microlink's node key.
- The allow list is fixed at build time.
- The direct path has been tested between two networks on one site, not across carrier-grade NAT.

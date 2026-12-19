# Tailcat server mode

How the device acts as a Tailcat server, alone or beside a tailnet, where each part lives in the
code, and what protects it. Read this before changing anything under `microlink/components/microlink/src/ml_tailcat*.c`
or the IPv6 parts of `wireguard_lwip`.

## The pieces

| File | What it does |
| --- | --- |
| `components/tailscale/__init__.py` | The `tailcat:` YAML block, its validation, and `CONFIG_LWIP_HOOK_IP6_ROUTE_CUSTOM`. |
| `components/tailscale/tailscale.cpp` | Passes the relay and allow list to microlink, publishes the Tailcat entities, runs the re-pair and reset-identity buttons, and offers the run-time allow list and client lookups to other components. |
| `src/ml_tailcat.c` | Tailcat's keys in NVS, its relay connection, the allow-list check, client ID allocation, the relay choice per destination key, the IPv6 route hook, the housekeeping tick, and the coord loop when there is no tailnet (STUN). |
| `src/ml_tailcat_region.c` | The relay region: the map fetch, the pick, the stored region, the checks every 6 hours, re-pair and reset identity. |
| `src/ml_tailcat_wire.c`, `include/ml_tailcat_wire.h` | Pure C, no ESP-IDF: the CBOR address encoder, base64url, the meow parser and the tunnel address for a key. |
| `src/ml_wg_mgr.c` | Meow handling, peer kinds, the unit's IPv6 address on the WireGuard netif, each client's IPv6 address, pre-shared key and identity on its WireGuard peer. |
| `src/ml_derp.c` | One relay connection per `ml_relay_t`, so the tailnet and Tailcat each have their own. |
| `components/wireguard_lwip/src/wireguard.c`, `wireguardif.c` | A second local identity on the one WireGuard device, and IPv6 through WireGuard. |
| `test/tailcat_wire_test.c`, `test/wg_identity_test.c` | Host tests: the wire format against Tailcat v0.8.0's vectors, and the second WireGuard identity. |

`src/`, `include/` and `test/` are under `microlink/components/microlink/`.

Every Tailcat path in microlink is behind `ml->tc`, so a device without the `tailcat:` block
behaves as upstream does.

## The address

`tc` + base64url (no padding) of a CBOR map, field for field as Tailcat's `wire.go` writes it:

| Key | Value |
| --- | --- |
| `p` | the device's Tailcat WireGuard public key (32 bytes) |
| `k` | the device's Tailcat disco public key (32 bytes) |
| `q` | the pre-shared key (32 bytes) |
| `r` | with a region of the Tailcat map: the region ID only, as a fixed-region address. With an own relay (`derp_host`): one region with one node, host name `h`, IPv4 `4`, and the ports when they are not the defaults |

The address is printed with `printf` to the ESP-IDF console once the relay is up, and again
when it changes. It never goes through `ESP_LOG`, so it stays out of the ESPHome log, the native
API and the web page. Treat it like a password: it holds the pre-shared key.

## The relay region

See `docs/adr/0004`. The map is `https://tailcat.dev/derpmap.json`, fetched with the header
`Tailcat-Mode: server` in a short-lived task at start, every 6 hours, and on re-pair. The pick
reuses microlink's region parser and netcheck. The region is stored in NVS (`tc_region`) with the
keys (`tc_wg_pri`, `tc_disco_pri`, `tc_psk`). Reset identity erases all four.

## Meow

A client sends `"meow" 0x01 <node key 32> <disco key 32>` to the device through Tailcat's relay.
A meow that arrives on the tailnet's relay is ignored. The device:

1. ignores it unless the relay-authenticated sender key (not the key inside the meow) is on the
   allow list, logging at most one line every 30 s. A node key or disco key that a tailnet peer
   already has is refused too.
2. adds the client as a Tailcat peer with an internal ID in `198.18.0.0/15` (never on the wire,
   never an allowed IP), its keys, the pre-shared key, the Tailcat identity and its IPv6
   address, and sends a CallMeMaybe with its LAN and STUN endpoints.
3. answers `"meow" 0x02`.

A client that meows again (a restart) gets the same answer, followed by a fresh CallMeMaybe. Over
a cellular modem no CallMeMaybe is sent, because the device's endpoints are not reachable there.
Tailcat clients keep their disco key across runs, so without that CallMeMaybe a restarted client
never learns the device's UDP endpoints and stays on the relay.

## Beside a tailnet

See `docs/adr/0001`. Each peer has a kind, tailnet or Tailcat.

- **Keys.** Tailcat has its own node key, disco key and pre-shared key. The WireGuard device holds
  both private keys and picks the identity for an incoming handshake by its mac1. A Tailcat peer
  is bound to the Tailcat identity.
- **Relays.** Two relay connections, each logged in with its own node key. A packet goes out on
  the relay of the peer that owns the destination key. A key that only a removed Tailcat client
  had is dropped rather than sent on the tailnet's relay.
- **Peer slots.** Tailnet peers, cached ones included, leave one slot per allowed client (up to
  `max_peers` minus one) free for Tailcat.
- **Lookups.** Anything that finds a peer by VPN IP, node ID or netmap matches tailnet peers only.
- **Housekeeping.** Tailcat's relay writer task runs Tailcat's tick (status, address printing,
  NotePreferred, region checks), so a control plane that is down never holds Tailcat up.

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
- **What a client can reach.** The device only. A Tailcat peer has no IPv4 allowed IP, so its IPv4
  is dropped by WireGuard, and IPv6 forwarding is off, so the tunnel does not lead into the LAN,
  the tailnet or to other clients.
- **Spoofing.** Inbound IPv6 is accepted only with the sending peer's own /128 as source, a
  unicast destination, and no ICMPv6 Neighbour Discovery (types 133-137). Two peers cannot hold
  the same address.
- **Linking the two identities.** Tailcat never uses the tailnet's keys or relays, and a
  handshake is only accepted for a peer bound to the identity it was made for.
- **Keys at rest.** The keys are in NVS. Turn on flash and NVS encryption if someone with the
  device in hand must not be able to read them.
- **Relay.** Tailcat's relay certificate is always checked against ESP-IDF's common CA bundle
  (`derp_tls_verify` applies to the tailnet's relays only). The relay sees who talks to whom and
  how much, never the content.

## Clients added at run time

A component that pairs clients itself (for example from a web page) uses these calls on
`TailscaleComponent`:

| Call | Where | What it does |
| --- | --- | --- |
| `set_tailcat_extra_allow(keys)` | main loop | Replaces the clients added at run time. The YAML `allow` keys always stay, and the two lists together hold at most 16 keys; extra ones are left out with a warning. A client that is no longer allowed has its peer removed, which closes its tunnel. |
| `tailcat_client_for_addr(addr, key)` | any task | The node key of the connected, allowed client whose tunnel address is `addr` (a source address in `fd7a:115c:a1e0::/48`). A reply to a forged source goes into the tunnel, so a LAN host can't pose as a client over TCP. |
| `tailcat_address(out)` | any task | The device's address once known. It holds the pre-shared key: never log it. |
| `tailcat_server_key(out)` | any task | The device's Tailcat node public key, for a fingerprint. |

Keys added at run time are not checked against `max_peers`: a newly allowed client needs a free
peer slot, and tailnet peers already holding slots are not evicted for it.

In microlink these are `microlink_tailcat_set_allow`, `microlink_tailcat_client_for_addr` and
`microlink_tailcat_server_key`. The allow list has a fixed capacity (`ML_TC_ALLOW_MAX`, 16) under
the Tailcat key lock, and the WireGuard manager task removes peers that left it
(`ml_tailcat_wg_tick`).

## Known gaps

- The direct path has been tested between two networks on one site, not across carrier-grade NAT.
- The map fetch uses `esp_http_client`, so the first region pick needs Wi-Fi or Ethernet, not the
  cellular modem path.

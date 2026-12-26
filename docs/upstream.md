# Where the code comes from, and what changed

This project started as [esphome-tailscale](https://github.com/Csontikka/esphome-tailscale) by
Csontikka. Its upstream is now [microlink](https://github.com/CamM2325/microlink) by Cameron
Malone (`docs/adr/0005`). Csontikka's ESPHome component under `components/tailscale` stays here as
this project's own code, under its MIT licence and credit. Both projects are watched for new
commits, and each commit is evaluated before anything is brought in (see
[Watching for changes](#watching-for-changes)). Everything
that comes from either keeps its licence.

The bundled libraries live in `microlink/`. That directory is
[microlink](https://github.com/CamM2325/microlink) by Cameron Malone, taken from its main branch
(the commit is named in the "vendor CamM2325/microlink" commit), not the older fork esphome-tailscale
ships. The ESPHome component's options that upstream microlink has no setting for (the home region
by latency, a Headscale `login_server` with its own key, the out-of-memory restart) are hooks below.

| Library | Author | Licence |
| --- | --- | --- |
| microlink (Tailscale protocol client) | Cameron Malone | MIT, `microlink/LICENSE` |
| microlink netcheck, `src/ml_netcheck.c` | Csontikka | MIT, `microlink/LICENSE` |
| wireguard_lwip | Daniel Hope (floorsense.nz) | BSD 3-Clause, `microlink/components/microlink/components/wireguard_lwip/LICENSE` |
| X25519 | Cryptography Research, Inc. | MIT, `microlink/x25519-license.txt` |

Tailcat server mode follows Tailcat v0.8.0 by Tailscale Inc (BSD 3-Clause,
`licenses/tailcat-LICENSE`). `NOTICE.md` lists every third-party part.

"Tailscale" is a trademark of Tailscale Inc., and "WireGuard" of Jason A. Donenfeld. Neither
project is affiliated with or endorses this code.

## Watching for changes

`.github/workflows/check-microlink-update.yml` looks at both projects every Monday and lists any new
commits in an issue. It changes no code. Evaluate each commit, note in the issue whether to take it,
and bring the chosen ones in on a branch. Then move that project in `.github/upstream-evaluated.json`
to the last commit evaluated.

Csontikka's v0.5.42 to v0.5.52 were evaluated on 26 Dec 2026. Taken: the WireGuard device wiped after a
failed start, the NAT type check, the longer wait for the old instance, the identity save errors and
the port per device. Already here: ESP-IDF 6 and the peer cache written only on change. Not taken:

- TLS session tickets and the session bound to its host name: this DERP client does not resume sessions.
- The receive burst and the ChaCha20 assembly: about 10% more upload speed, for new assembly in the
  code that encrypts every packet.
- Extra relay connections to a peer's home region: they help a device that starts connections itself.
  This one answers clients, which have already dialled its relay.
- The changes for boards without PSRAM: Tailcat needs PSRAM.

## What this project adds

Tailcat code lives in files of its own (`microlink/components/microlink/src/ml_tailcat*.c`,
`include/ml_tailcat*.h`, `test/tailcat_*`). Files that come from upstream get short hook calls
into it, each marked with an `esphome-tailcat:` comment (see `docs/adr/0002`). To see every change
to an upstream file:

```sh
git diff <upstream release tag> -- components/tailscale microlink
```

The hooks in upstream files, by file:

| File | Hook |
| --- | --- |
| `components/tailscale/*` | The `tailcat:` block, the Tailcat entities, passing the config to microlink, the local UDP port from the MAC address (`wireguard_port`), the time a restart waits for the old instance, and the `debug_log` switch sending `vpn_diag` lines to the ESPHome logger. |
| `microlink/.../CMakeLists.txt` | The Tailcat sources, `ml_diag.c`, `ml_key_renew.c` and `esp_http_client`. |
| `include/microlink.h` | Tailcat config fields and calls; `ipn_version`, `preferred_derp_region`, `derp_tls_no_verify`, the netcheck override, `ctrl_port` and the Noise key fetch; `wg_port`; key expiry and out-of-memory getters. |
| `include/microlink_internal.h` | Peer kind, `ml_relay_t`, the relay tag on received packets, `ml->tc`, netcheck and out-of-memory state, prototypes, the per-relay diagnostics counters, a Tailcat client's instance ID, the NAT check's reference server. |
| `src/microlink.c` | Tailcat init, start, stop and deinit, rebind, `microlink_send` matching tailnet peers, the component's getters, empty peer slots reported as not found, the public keys derived at load and a failed save reported, the configured UDP port. |
| `src/ml_coord.c` | `ml_derp_region_from_json`, Tailcat alone instead of the coord loop, `IPNVersion`, the netcheck override after a PING, the out-of-memory count, the Headscale port and `/key` fetch, bounded JSON nesting, the register request wiped, a lost filter update resetting the filter, an expired node key replaced (`ml_key_renew.c`), the key expiry date cleared when expiry is turned off and read from long-poll updates too, a registration when that date has passed, the NAT type check by server address. |
| `src/ml_derp.c` | Parameterised by `ml_relay_t` (one I/O task per relay), certificate checks per relay, oversized relayed packets dropped, diagnostics lines, the quiet-link check and the 5 s write wait. |
| `src/ml_wg_mgr.c` | Peer kinds, the meow handler, Tailcat identity and keys per peer, slot reservation, IPv6 on the netif, diagnostics lines, the probe table in PSRAM, WireGuard started for Tailcat after 20 s without the tailnet, the tailnet address set when it arrives or changes, no path probes to cached peers before the map, a client's direct path dropped when a new process of it says meow, the address of an expired direct path cleared with or without a session, and one learned only from packets cleared after 15 s without any, WireGuard's source port taken from the DISCO socket at each send. |
| `src/nacl_box.c` | The shared-key cache holds entries for both identities, grows with `max_peers` and is in PSRAM. |
| `src/ml_net_io.c` | Diagnostics lines for direct disco and handshake packets. |
| `components/wireguard_lwip/*` | A second local identity, IPv6-only peers, second-identity peers kept to the device itself, handshake diagnostics, handshake timestamps starting above the ones older firmware saved, an address learned from packets dropped when they stop, the link kept up after the first session, and expired sessions and key copies wiped (smartalock/wireguard-lwip 8db46df, aff369c, ca23ec9, 90076a2, cd329e5, f8818c0; without its return to the configured address, as `ml_wg_mgr.c` owns the endpoint). |

`include/ml_diag.h` and `src/ml_diag.c` are this project's own: the diagnostics log that the hooks
above write to. The quiet-link check and the 5 s write wait in `src/ml_derp.c` fix upstream
behaviour and are candidates to offer upstream (ADR 0002).

`src/ml_netcheck.c` is not in upstream microlink: it is the fork's netcheck, kept for the
`netcheck_override` option and Tailcat's region pick.

Every hook carries an `esphome-tailcat` comment, except in `CMakeLists.txt`, which is checked by its
text. `tools/hooks.txt` lists how many each file has, and `python3 tools/check_hooks.py` fails when
one is gone. The Tailcat checks workflow runs it, with the Tailcat host tests and microlink's own host tests
(`microlink/test/host`), on every push and pull request to main. Change the count when you add or remove a hook. The check only counts comments: a hook
whose code was lost in a merge but whose comment stayed still passes, so build and test as well.

## Taking a new upstream release

Copy the new CamM2325/microlink tree over `microlink/` in a commit of its own, then put the
hooks back on top of it.

Then run `python3 tools/check_hooks.py` and the host tests, and build both examples (see `CONTRIBUTING.md`). A conflict in an upstream
file usually means upstream changed the code next to a hook: keep upstream's change and put the
hook back. `README.md`, `SECURITY.md` and `.gitignore` are this project's own, so keep ours there.

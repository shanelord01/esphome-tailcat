# Where the code comes from, and what changed

This repository is [esphome-tailscale](https://github.com/Csontikka/esphome-tailscale) by
Csontikka, with this project's Tailcat commits on top (see `docs/adr/0003`). Everything that
comes from upstream keeps upstream's licence and history. `git log` shows upstream's release this
is based on, and the commits after it are this project's.

The bundled libraries live in `microlink/`, as upstream has them:

| Library | Author | Licence |
| --- | --- | --- |
| microlink (Tailscale protocol client) | Cameron Malone | MIT, `microlink/LICENSE` |
| wireguard_lwip | Daniel Hope (floorsense.nz) | BSD 3-Clause, `microlink/components/microlink/components/wireguard_lwip/LICENSE` |
| X25519 | Cryptography Research, Inc. | MIT, `microlink/x25519-license.txt` |

Tailcat server mode follows Tailcat v0.8.0 by Tailscale Inc (BSD 3-Clause,
`licenses/tailcat-LICENSE`). `NOTICE.md` lists every third-party part.

"Tailscale" is a trademark of Tailscale Inc., and "WireGuard" of Jason A. Donenfeld. Neither
project is affiliated with or endorses this code.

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
| `components/tailscale/*` | The `tailcat:` block, the Tailcat entities, and passing the config to microlink. |
| `microlink/.../CMakeLists.txt` | The Tailcat sources and `esp_http_client`. |
| `include/microlink.h` | Tailcat config fields and the Tailcat status and action calls. |
| `include/microlink_internal.h` | Peer kind, `ml_relay_t`, the relay tag on received packets, `ml->tc`, prototypes. |
| `src/microlink.c` | Tailcat init, start, stop and deinit, rebind, and `microlink_send` matching tailnet peers. |
| `src/ml_coord.c` | `ml_derp_region_from_json` (upstream's region parser, made callable), Tailcat alone instead of the coord loop, netmap sweeps that skip Tailcat peers. |
| `src/ml_netcheck.c` | `ml_netcheck_pick_best_in` (upstream's netcheck over any region list). |
| `src/ml_derp.c` | Parameterised by `ml_relay_t`, a per-relay tick, and two upstream fixes (relay EOF, writer teardown). |
| `src/ml_wg_mgr.c` | Peer kinds, the meow handler, Tailcat identity and keys per peer, slot reservation, IPv6 on the netif. |
| `components/wireguard_lwip/*` | A second local identity, and IPv6 through WireGuard. |

Every hook carries an `esphome-tailcat` comment, except in `CMakeLists.txt`, which is checked by its
text. `tools/hooks.txt` lists how many each file has, and `python3 tools/check_hooks.py` fails when
one is gone. The Tailcat checks workflow runs it, with the host tests, on every push and pull request
to main. Change the count when you add or remove a hook. The check only counts comments: a hook
whose code was lost in a merge but whose comment stayed still passes, so build and test as well.

## Taking a new upstream release

```sh
git remote add upstream https://github.com/Csontikka/esphome-tailscale.git   # once
git fetch upstream --tags
git rebase --onto <new tag> <old tag> main
```

Then run `python3 tools/check_hooks.py` and the host tests, and build both examples (see `CONTRIBUTING.md`). A conflict in an upstream
file usually means upstream changed the code next to a hook: keep upstream's change and put the
hook back. `README.md`, `SECURITY.md` and `.gitignore` are this project's own, so keep ours there.

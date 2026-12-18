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

## Taking a new upstream release

```sh
git remote add upstream https://github.com/Csontikka/esphome-tailscale.git   # once
git fetch upstream --tags
git rebase --onto <new tag> <old tag> main
```

Then run the host tests and build both examples (see `CONTRIBUTING.md`). A conflict in an upstream
file usually means upstream changed the code next to a hook: keep upstream's change and put the
hook back. `README.md`, `SECURITY.md` and `.gitignore` are this project's own, so keep ours there.

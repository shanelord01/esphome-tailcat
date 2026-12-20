# Third-party code

This repository includes code from other projects. Each part keeps its own licence and copyright
notice, which must stay with it when you copy or redistribute it.

| Part | Where | Author | Licence | Licence file |
| --- | --- | --- | --- | --- |
| ESPHome Tailscale component | `components/tailscale/` | Csontikka, [esphome-tailscale](https://github.com/Csontikka/esphome-tailscale) (see `docs/upstream.md`) | MIT | `LICENSE` |
| microlink (Tailscale protocol client) | `microlink/components/microlink/` | Cameron Malone, [microlink](https://github.com/CamM2325/microlink) | MIT | `microlink/LICENSE` |
| microlink zero-copy mode | `microlink/components/microlink/src/ml_zerocopy.c` | dj-oyu | MIT | `microlink/LICENSE` |
| wireguard_lwip | `microlink/components/microlink/components/wireguard_lwip/` | Daniel Hope (floorsense.nz) | BSD 3-Clause | `microlink/components/microlink/components/wireguard_lwip/LICENSE` |
| microlink netcheck (DERP region latency) | `microlink/components/microlink/src/ml_netcheck.c` | Csontikka, [microlink fork](https://github.com/Csontikka/microlink) | MIT | `microlink/LICENSE` |
| X25519 | `microlink/components/microlink/components/wireguard_lwip/src/crypto/refc/x25519.c`, `.h` | Cryptography Research, Inc. | MIT | `microlink/x25519-license.txt` |
| Tailcat server mode: address and meow formats, server behaviour, test vectors | `microlink/components/microlink/src/ml_tailcat.c`, `src/ml_tailcat_wire.c`, `include/ml_tailcat_wire.h`, `test/tailcat_wire_test.c`, and `tailcat_handle_meow` in `src/ml_wg_mgr.c` | Tailscale Inc & contributors, [Tailcat](https://github.com/tailscale/tailcat) v0.8.0 | BSD 3-Clause | `licenses/tailcat-LICENSE` |
| Other cryptography | `poly1305-donna` (Andrew Moon), `chacha20` (after D. J. Bernstein) under `components/wireguard_lwip/src/crypto/refc/`, and `src/nacl_box.c` (after TweetNaCl) | Various | Public domain (poly1305-donna also MIT) | In each file's header |

This project's changes to upstream code are marked with `esphome-tailcat:` comments (see
[`docs/upstream.md`](docs/upstream.md)). This project's own code is under the MIT licence in
[`licenses/esphome-tailcat-LICENSE`](licenses/esphome-tailcat-LICENSE).

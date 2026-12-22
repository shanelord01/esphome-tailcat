# Contributing

Thanks for helping. Test reports from other boards are as useful as code, so please open an issue
with what you tried, the board, and what happened.

## Layout

| Path | What |
| --- | --- |
| `components/tailscale/` | The ESPHome component (Python config and the C++ wrapper). |
| `microlink/components/microlink/` | microlink, the C Tailscale client, with Tailcat server mode added. |
| `microlink/components/microlink/components/wireguard_lwip/` | WireGuard for lwIP. |
| `docs/tailcat.md` | How Tailcat mode works and its security model. |
| `docs/upstream.md` | Where the code comes from, and how to take a new upstream release. |
| `examples/` | Buildable YAML for both modes. |

## Build an example

You need ESPHome 2026.11 or later. To build against your local checkout instead of GitHub, point
`external_components` at it:

```yaml
external_components:
  - source:
      type: local
      path: /path/to/esphome-tailcat/components
    components: [tailscale]
```

Make the same change in a copy of an example, put a `secrets.yaml` with the values it lists next
to it, then:

```bash
esphome compile tailcat.yaml
```

## Host test

The address encoder and meow parser are plain C and are tested on your computer against vectors
from Tailcat's Go code:

```bash
cd microlink/components/microlink
cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -Iinclude \
   test/tailcat_wire_test.c src/ml_tailcat_wire.c -o /tmp/tailcat_wire_test && /tmp/tailcat_wire_test
```

The second WireGuard identity has its own test, with stubs for lwIP:

```bash
cd microlink/components/microlink
W=components/wireguard_lwip/src
cc -std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare \
   -Wno-unterminated-string-initialization -Itest/wg_stubs -I$W test/wg_identity_test.c \
   $W/wireguard.c $W/crypto.c $W/crypto/refc/{blake2s,chacha20,chacha20poly1305,poly1305-donna,x25519}.c \
   -o /tmp/wg_identity_test && /tmp/wg_identity_test
```

Each prints `all passed`.

If you change an upstream file, `python3 tools/check_hooks.py` checks that every Tailcat hook is
still there (see `docs/upstream.md`).

## Test on a device

1. Build and flash `examples/tailcat.yaml` with your client key in `secrets.yaml`.
2. Read the address from the serial console (`[tailcat] address: tc...`).
3. `printf 'GET / HTTP/1.0\r\n\r\n' | tailcat <address> 80` should return `HTTP/1.1 200 OK`.
4. `tailcat ping --until-direct <address>` reports `via <ip>:<port>` once the path is direct.
5. A second client key that is not allowed (`tailcat genkey --client --key=other`, then
   `tailcat --key=other <address> 80`) should get no answer.
6. With an `auth_key` as well: `tailscale ping <device>` and HTTP to its tailnet address still
   work while a Tailcat client is connected.
7. The re-pair button prints a new address that works, and the old one stops answering.

Please include the results of these steps in a pull request that touches the network code.

## Changes to upstream code

`components/tailscale/` and `microlink/` come from upstream (see `docs/upstream.md` and
`docs/adr/0002`). Each upstream commit is evaluated first, and only what we choose is brought in, so:

- Put Tailcat code in files of its own. In an upstream file, add only a short hook call into
  that code, marked with an `esphome-tailcat:` comment that says why.
- Do not reformat or reorganise upstream files.
- A Tailscale-only device must behave exactly as upstream's does.
- Send fixes to upstream's own code to upstream as a pull request.

## Code review

Network code here is security-sensitive. Pull requests that touch packet parsing, keys, routing or
the allow list get a careful review, and should say what was checked (buffer bounds, which thread
runs what, ownership of `pbuf`s, behaviour in Tailscale mode).

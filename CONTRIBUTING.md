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
| `docs/upstream.md` | Where the code comes from and every change made to it. |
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

It prints `all passed`.

## Test on a device

1. Build and flash `examples/tailcat.yaml` with your client key in `secrets.yaml`.
2. Read the address from the serial console (`[tailcat] address: tc...`).
3. `printf 'GET / HTTP/1.0\r\n\r\n' | tailcat <address> 80` should return `HTTP/1.1 200 OK`.
4. `tailcat ping --until-direct <address>` reports `via <ip>:<port>` once the path is direct.
5. A second client key that is not allowed (`tailcat genkey --client --key=other`, then
   `tailcat --key=other <address> 80`) should get no answer.

Please include the results of these steps in a pull request that touches the network code.

## Changes to upstream code

`components/tailscale/` and `microlink/` follow upstream projects (see `docs/upstream.md`).
To keep later merges possible:

- Keep changes small and in place. Do not reformat upstream files.
- Mark each change with an `esphome-tailcat:` comment that says why.
- Gate Tailcat-only behaviour on `config.tailcat`, so Tailscale mode does not change.
- Add an entry to `docs/upstream.md`.
- Fixes that are not Tailcat-specific are worth sending upstream too.

## Code review

Network code here is security-sensitive. Pull requests that touch packet parsing, keys, routing or
the allow list get a careful review, and should say what was checked (buffer bounds, which thread
runs what, ownership of `pbuf`s, behaviour in Tailscale mode).

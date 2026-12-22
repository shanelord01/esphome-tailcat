# Rebase onto CamM2325/microlink: scope and test plan

Agreed with Shane on 20 December 2026. See ADRs 0005 to 0007.

## Scope

Parity with `main` at 237e856 (the old microlink with the PR 4 audit fixes): every YAML option, entity and behaviour works the same on the new base. Added on top: the audit fixes `main` lacked. Nothing else. Caravan's run-time allow list, PSRAM task stacks and crash guard come in a later PR.

Accepted differences from `main`:

- When its node key expires, the device registers again with the same node key and its auth key, without restarting the VPN instance. `main` made a new node key. Not tested with a key that has really expired.
- No restart for a stale tailnet map: upstream always fetches the full map on reconnect.
- Tailnet ACLs use upstream microlink's packet filter (IPv4 and IPv6) in place of ours.
- A saved auth key is used only when the build has the auth key entity (ADR 0006).
- ESP-IDF 6 only (ADR 0007).

Kept as on `main`: the out-of-memory restart counts only on boards without PSRAM.

Headscale (`login_server`) is kept for parity but is untested on hardware, and the README says so.

## Hardware tests (Freenove ESP32-S3)

Run in order. Stop and report at the first surprise.

1. Tailcat alone, on an erased board: the relay connects and registers, and the Tailcat command-line client on mac-mini (a key on the allow list) loads the web page through Tailcat while a key not on the list gets no answer. Re-pair gives a new address that answers while the old one goes quiet, Reset Identity gives a new address kept after a restart, and the VPN switch stops and restarts it. Run the client checks again with the board side by side with the tailnet.
2. Saved auth key: flash a build with the auth key entity, enter a dummy key, then flash a Tailcat-only build. It logs the warning and never contacts the control server.
3. Side by side: tailnet and Tailcat together, with the board on a single-use key tagged `tag:tailcat-test`. A temporary policy grant lets Shane's computers reach it on tcp 80 only: the web page loads from mac-mini, ping from mac-mini is dropped by the board's own filter, and Home Assistant is refused. `netcheck_override` on; 30 minutes with steady memory. The temporary policy and key are removed afterwards.

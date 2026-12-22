# Upstream is CamM2325/microlink

Csontikka's esphome-tailscale was a fork of CamM2325/microlink, far behind the original, which already had device-side ACLs, one relay task, in-place key renewal and ESP-IDF 6 support. We take microlink from CamM2325 main, rebase Tailcat onto it, and send fixes and Tailcat there. CamM2325 ships no ESPHome component, so Csontikka's MIT component under `components/tailscale` stays here as this project's own code, credited in NOTICE.md, and Csontikka is no longer tracked. Supersedes the upstream part of ADR 0003.

Corrected by [ADR 0009](0009-watch-both-upstreams.md): Csontikka's new commits are watched and evaluated again. The "in-place key renewal" above is a new registration with the same node key, not a new key. This project replaces the key itself (`src/ml_key_renew.c`).

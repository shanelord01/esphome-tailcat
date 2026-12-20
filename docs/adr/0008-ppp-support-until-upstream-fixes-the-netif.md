---
status: accepted, temporary
---

# PPP support stays on until upstream fixes the WireGuard interface

On ESP-IDF 6, a check that runs whenever an interface goes up or down reads the interface's
state pointer as IDF's own record, unless PPP or bridge support is built in. microlink keeps its
WireGuard device in that pointer, so the board panics as the tunnel comes up and restarts in a
loop ([CamM2325/microlink issue 48](https://github.com/CamM2325/microlink/issues/48)). The
component turns on `CONFIG_LWIP_PPP_SUPPORT`, which makes IDF keep its record in client data,
empty on microlink's interface. It costs about 21 KB of flash and nothing uses PPP. Moving the
device out of the state pointer here would be a hook across about 80 lines of upstream code
(against ADR 0002), so the fix is left to upstream. Remove the option when upstream fixes issue
48, and run the hardware tests again.

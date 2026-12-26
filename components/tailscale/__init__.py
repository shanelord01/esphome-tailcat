import os
import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.const import (
    CONF_ID,
    STATE_CLASS_MEASUREMENT,
)
from esphome.components.esp32 import (
    require_vfs_select,
    add_idf_component,
    add_idf_sdkconfig_option,
    include_builtin_idf_component,
)
from esphome.components import binary_sensor, text_sensor, sensor

CODEOWNERS = ["@shanelord01"]
DEPENDENCIES = ["esp32"]
AUTO_LOAD = ["binary_sensor", "text_sensor", "sensor", "button", "switch", "text"]


def _validate_network(config):
    """Validate that either wifi or ethernet is configured."""
    import esphome.core as core

    full = core.CORE.raw_config
    if "wifi" not in full and "ethernet" not in full:
        raise cv.Invalid(
            "The tailscale component requires either 'wifi:' or 'ethernet:' "
            "to be configured. Add one of them to your YAML."
        )
    # esphome-tailcat: Tailcat's second relay connection and identity need PSRAM.
    tailscale_conf = full.get("tailscale")
    if isinstance(tailscale_conf, dict) and CONF_TAILCAT in tailscale_conf and "psram" not in full:
        raise cv.Invalid("tailcat needs a board with PSRAM: add 'psram:' or remove 'tailcat:'")
    return config


FINAL_VALIDATE_SCHEMA = _validate_network

CONF_AUTH_KEY = "auth_key"
CONF_HOSTNAME = "hostname"
CONF_MAX_PEERS = "max_peers"
CONF_LOGIN_SERVER = "login_server"
CONF_DISABLE_TELEMETRY = "disable_telemetry"
CONF_NETCHECK_OVERRIDE = "netcheck_override"
CONF_DERP_TLS_VERIFY = "derp_tls_verify"
CONF_NETCHECK_OVERRIDE_THRESHOLD = "netcheck_override_threshold"
CONF_IPN_VERSION = "ipn_version"
CONF_NETMAP_BUFFER_KB = "netmap_buffer_kb"
CONF_DERP_REGION = "derp_region"
CONF_WIREGUARD_PORT = "wireguard_port"  # esphome-tailcat
CONF_TAILCAT = "tailcat"
CONF_ALLOW = "allow"
CONF_DERP_HOST = "derp_host"
CONF_DERP_IPV4 = "derp_ipv4"
CONF_DERP_PORT = "derp_port"
CONF_REGION_ID = "region_id"
tailscale_ns = cg.esphome_ns.namespace("tailscale")
TailscaleComponent = tailscale_ns.class_("TailscaleComponent", cg.Component)


def _tailcat_key(value):
    """A client node key as `tailcat genkey --client` prints it: nodekey:<64 hex>, or bare hex."""
    value = cv.string_strict(value).strip().lower()
    if value.startswith("nodekey:"):
        value = value[len("nodekey:"):]
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise cv.Invalid("expected a node key: nodekey: followed by 64 hex characters")
    return value


def _host_name(value):
    """A DNS host name (letters, digits, hyphens, dots), as the relay's TLS certificate names it."""
    import re

    value = cv.string_strict(value).strip().lower()
    label = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    if len(value) > 63 or not re.fullmatch(rf"{label}(\.{label})+", value):
        raise cv.Invalid("expected a host name such as tc302a.ipn.dev (at most 63 characters)")
    return value


TAILCAT_SCHEMA = cv.Schema(
    {
        # Client node keys allowed to connect. Required: an empty list would let no one in.
        cv.Required(CONF_ALLOW): cv.All(cv.ensure_list(_tailcat_key), cv.Length(min=1, max=16)),
        # The relay. Leave all of these out to use the nearest region of
        # https://tailcat.dev/derpmap.json, picked once when the identity is made and kept.
        # region_id pins a region of that map instead. derp_host names a relay of your own
        # (no map; the address embeds it).
        cv.Optional(CONF_REGION_ID): cv.int_range(min=1, max=65535),
        cv.Optional(CONF_DERP_HOST): _host_name,
        cv.Optional(CONF_DERP_IPV4): cv.ipv4address,
        cv.Optional(CONF_DERP_PORT): cv.port,
    }
)


def _validate_tailcat_relay(tc):
    if CONF_DERP_HOST in tc and CONF_REGION_ID in tc:
        raise cv.Invalid("tailcat: set derp_host (own relay) or region_id (tailcat.dev region), not both")
    if CONF_DERP_HOST not in tc and (CONF_DERP_IPV4 in tc or CONF_DERP_PORT in tc):
        raise cv.Invalid("tailcat: derp_ipv4 and derp_port go with derp_host")
    return tc


def _validate_tailcat(config):
    """Tailcat runs beside the tailnet (auth_key set) or alone (no auth_key)."""
    if CONF_TAILCAT not in config:
        if not config[CONF_AUTH_KEY]:
            raise cv.Invalid("auth_key is required (unless tailcat is set)")
        return config
    # Without auth_key the tailnet can still join later, with a key entered at run time (the
    # auth_key text entity), so login_server, derp_region and netcheck_override are accepted.
    allow = config[CONF_TAILCAT][CONF_ALLOW]
    if len(set(allow)) != len(allow):
        raise cv.Invalid("tailcat allow: the same key is listed twice")
    # One peer slot per allowed client is kept for Tailcat, and at least one more is left for
    # the tailnet, which can join later with a key entered at run time.
    limit = config[CONF_MAX_PEERS] - 1
    if len(allow) > limit:
        raise cv.Invalid(
            f"tailcat allow: {len(allow)} keys but only {limit} peer slots for them; raise max_peers"
        )
    return config


def _validate_login_server(value):
    """[https://|http://]host[:port], no path. No scheme means https."""
    import re

    value = cv.string(value).strip()
    if not value:
        return ""
    m = re.fullmatch(r"(?:(https?)://)?([A-Za-z0-9.-]{1,63})(?::(\d{1,5}))?/?", value)
    if not m:
        raise cv.Invalid(
            "login_server: give a host name, optionally with https:// or http:// and a port "
            "(for example https://headscale.example.com)"
        )
    port = int(m.group(3)) if m.group(3) else 0
    if port > 65535:
        raise cv.Invalid("login_server: port out of range")
    return value


def _parse_login_server(value):
    import re

    m = re.fullmatch(r"(?:(https?)://)?([A-Za-z0-9.-]+)(?::(\d+))?/?", value)
    return (m.group(1) or "https"), m.group(2), int(m.group(3) or 0)


def _validate_derp_choice(config):
    if CONF_DERP_REGION in config and config[CONF_NETCHECK_OVERRIDE]:
        raise cv.Invalid(
            "derp_region sets the home DERP region explicitly and netcheck_override "
            "picks it by measured latency - set only one of them"
        )
    return config


CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(TailscaleComponent),
            cv.Optional(CONF_AUTH_KEY, default=""): cv.string,
            cv.Optional(CONF_HOSTNAME, default=""): cv.string,
            cv.Optional(CONF_MAX_PEERS, default=16): cv.int_range(min=1, max=64),
            cv.Optional(CONF_LOGIN_SERVER, default=""): _validate_login_server,
            # esphome-tailcat: telemetry is removed. The option is still accepted, and ignored,
            # so existing configs keep validating.
            cv.Optional(CONF_DISABLE_TELEMETRY): cv.boolean,
            # Measure every DERP region and adopt the fastest one instead of the
            # built-in default (region 4). Off by default: a home-region
            # change has to be announced to every peer, so it is disruptive. The
            # selection follows the reference client: the fastest region at first,
            # then sticky (netcheck_override_threshold). Useful when the
            # device is far from the default region (e.g. Frankfurt fallback on a
            # device in Australia) — see the README.
            cv.Optional(CONF_NETCHECK_OVERRIDE, default=False): cv.boolean,
            # Verify the DERP relay's TLS certificate (ESP-IDF certificate bundle).
            # Off only for a self-hosted relay with a private CA.
            cv.Optional(CONF_DERP_TLS_VERIFY, default=True): cv.boolean,
            cv.Optional(
                CONF_NETCHECK_OVERRIDE_THRESHOLD, default="10ms"
            ): cv.positive_time_period_milliseconds,
            # Reported to the control plane as Hostinfo.IPNVersion. Default off
            # (omitted): a public client should not claim a version by default.
            # Set it only to clear the admin console's "Device is too old" gate,
            # e.g. ipn_version: "1.98.9". See README (Troubleshooting).
            cv.Optional(CONF_IPN_VERSION, default=""): cv.string,
            # Size (KB) of the PSRAM buffer microlink allocates for a netmap fetch
            # (and afterwards of the long-poll accumulator). Since #48 the fetch
            # needs one such block, not two. Without PSRAM nothing is pre-allocated
            # and this is only the upper limit for the tailnet map. The Kconfig default (512) is sized for
            # 300+ peer tailnets; on a 2 MB-PSRAM board that shares PSRAM with
            # other components the 2 x 512 KB allocation fails and every
            # MapRequest dies within milliseconds of a successful registration
            # (#45). 128 is plenty below ~50 peers. No default here on purpose:
            # unset leaves the Kconfig value (and any sdkconfig_options override)
            # untouched, so existing builds do not change.
            cv.Optional(CONF_NETMAP_BUFFER_KB): cv.int_range(min=64, max=2048),
            # Home DERP region, set explicitly (the persistent counterpart of
            # `tailscale debug force-prefer-derp`), e.g. 18 = Paris. Unset keeps
            # the built-in default (4, Frankfurt). A region the tailnet's DERP map
            # does not have falls back to one it has. See the README.
            cv.Optional(CONF_DERP_REGION): cv.int_range(min=1, max=65535),
            cv.Optional(CONF_WIREGUARD_PORT): cv.int_range(min=1024, max=65535),
            # esphome-tailcat: a Tailcat server, beside the tailnet when auth_key is set and
            # alone when it is not (see UPSTREAM.md).
            cv.Optional(CONF_TAILCAT): cv.All(TAILCAT_SCHEMA, _validate_tailcat_relay),
        }
    ),
    _validate_derp_choice,
    _validate_tailcat,
)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)

    cg.add(var.set_auth_key(config[CONF_AUTH_KEY]))
    cg.add(var.set_hostname(config[CONF_HOSTNAME]))
    cg.add(var.set_max_peers(config[CONF_MAX_PEERS]))

    if config[CONF_LOGIN_SERVER]:
        scheme, host, port = _parse_login_server(config[CONF_LOGIN_SERVER])
        cg.add(var.set_login_server(config[CONF_LOGIN_SERVER]))
        cg.add(var.set_login_host(host, port, scheme == "http"))
        if scheme == "https":
            # The ts2021 connection itself runs over TLS, checked against the CA bundle.
            add_idf_sdkconfig_option("CONFIG_ML_CTRL_TLS", True)

    cg.add(var.set_netcheck_override(config[CONF_NETCHECK_OVERRIDE]))
    cg.add(var.set_derp_tls_verify(config[CONF_DERP_TLS_VERIFY]))
    if CONF_DERP_REGION in config:
        cg.add(var.set_derp_region(config[CONF_DERP_REGION]))
    if CONF_WIREGUARD_PORT in config:
        cg.add(var.set_wireguard_port(config[CONF_WIREGUARD_PORT]))
    cg.add(
        var.set_netcheck_override_threshold(
            config[CONF_NETCHECK_OVERRIDE_THRESHOLD].total_milliseconds
        )
    )

    if CONF_TAILCAT in config:
        tc = config[CONF_TAILCAT]
        ipv4 = str(tc[CONF_DERP_IPV4]) if CONF_DERP_IPV4 in tc else ""
        cg.add(
            var.set_tailcat_relay(
                tc.get(CONF_DERP_HOST, ""), ipv4, tc.get(CONF_DERP_PORT, 443), tc.get(CONF_REGION_ID, 0)
            )
        )
        for key in tc[CONF_ALLOW]:
            cg.add(var.add_tailcat_allow_key(list(bytes.fromhex(key))))
        # Replies to clients (fd7a:115c:a1e0::/48, a different /64 each) need the IPv6 route hook
        # in microlink's ml_tailcat.c.
        add_idf_sdkconfig_option("CONFIG_LWIP_HOOK_IP6_ROUTE_CUSTOM", True)

    cg.add(var.set_ipn_version(config[CONF_IPN_VERSION]))
    # microlink wakes its DERP I/O tasks through an eventfd in select(), which needs VFS
    # select support (ESPHome turns it off unless a component asks for it).
    require_vfs_select()
    # The Tailcat region map fetch uses ESP-IDF's esp_http_client, which ESPHome
    # excludes by default to save compile time: re-enable it. (TLS uses the
    # mbedtls certificate bundle already enabled below.)
    include_builtin_idf_component("esp_http_client")

    # microlink sizes the static `ml_peer_t peers[ML_MAX_PEERS]` array at compile
    # time from CONFIG_ML_MAX_PEERS (default 16), and microlink_init() clamps the
    # runtime config to that compile-time ceiling. Propagate the YAML value into
    # sdkconfig so the compiled ceiling matches the runtime intent.
    add_idf_sdkconfig_option("CONFIG_ML_MAX_PEERS", config[CONF_MAX_PEERS])

    # Both MapResponse buffers are compile-time Kconfig sizes (microlink_internal.h
    # derives ML_H2_BUFFER_SIZE / ML_JSON_BUFFER_SIZE from them). One YAML knob
    # sets both - the Kconfig help says to keep them equal. Only emitted when the
    # user asked for it, so the Kconfig default / a manual sdkconfig_options
    # override keeps working unchanged (#45).
    if CONF_NETMAP_BUFFER_KB in config:
        add_idf_sdkconfig_option("CONFIG_ML_H2_BUFFER_SIZE_KB", config[CONF_NETMAP_BUFFER_KB])
        add_idf_sdkconfig_option("CONFIG_ML_JSON_BUFFER_SIZE_KB", config[CONF_NETMAP_BUFFER_KB])

    # Sensors are created via platform YAML files (binary_sensor.py, text_sensor.py, sensor.py)
    # They are auto-loaded and auto-configured - user doesn't need to add them manually

    # Find project root (where microlink submodule lives)
    this_dir = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.abspath(os.path.join(this_dir, "..", ".."))
    ml_base = os.path.join(project_root, "microlink", "components", "microlink").replace("\\", "/")
    ml_include = f"{ml_base}/include"
    ml_src = f"{ml_base}/src"
    override_h = f"{ml_base}/ml_config_override.h"

    # Required ESP-IDF sdkconfig for Tailscale/WireGuard
    add_idf_sdkconfig_option("CONFIG_SPIRAM", True)
    add_idf_sdkconfig_option("CONFIG_SPIRAM_IGNORE_NOTFOUND", True)
    add_idf_sdkconfig_option("CONFIG_SPIRAM_MODE_OCT", True)
    add_idf_sdkconfig_option("CONFIG_SPIRAM_SPEED_80M", True)
    # esphome-tailcat: no CONFIG_LWIP_IP_FORWARD. This component never advertises routes, and with forwarding
    # on, lwIP sent any tunnel packet not addressed to the device out to the LAN.
    add_idf_sdkconfig_option("CONFIG_LWIP_IPV6", True)
    # ESP-IDF 6 takes an interface's state pointer for its own record unless PPP or bridge
    # support is built in, and microlink's WireGuard interface keeps its device there: the
    # device panics in esp_netif_is_netif_up as the tunnel comes up. PPP support moves IDF's
    # record into client data, which is empty on that interface. Remove once
    # CamM2325/microlink issue 48 is fixed (docs/adr/0008).
    add_idf_sdkconfig_option("CONFIG_LWIP_PPP_SUPPORT", True)
    add_idf_sdkconfig_option("CONFIG_LWIP_CHECK_THREAD_SAFETY", False)
    add_idf_sdkconfig_option("CONFIG_LWIP_MAX_SOCKETS", 24)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_CERTIFICATE_BUNDLE", True)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_DEFAULT_FULL", True)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_CHACHAPOLY_C", True)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_CHACHA20_C", True)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_POLY1305_C", True)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_HKDF_C", True)

    # ESPHome defaults CONFIG_LOG_MAXIMUM_LEVEL to ERROR (1), which compiles
    # out all ESP_LOGI/ESP_LOGW calls at the preprocessor level. Raise to INFO
    # so the runtime debug log switch can enable microlink logs via esp_log_level_set().
    add_idf_sdkconfig_option("CONFIG_LOG_MAXIMUM_LEVEL_ERROR", False)
    add_idf_sdkconfig_option("CONFIG_LOG_MAXIMUM_LEVEL_INFO", True)

    # Enable per-tag runtime log level control (esp_log_level_set)
    # ESPHome defaults to CONFIG_LOG_TAG_LEVEL_IMPL_NONE which makes it a no-op
    add_idf_sdkconfig_option("CONFIG_LOG_TAG_LEVEL_IMPL_NONE", False)
    add_idf_sdkconfig_option("CONFIG_LOG_TAG_LEVEL_IMPL_LINKED_LIST", True)

    # Add microlink include paths. On older ESPHome (and the arduino path)
    # these -I flags let the headers resolve directly; on the 2026.7+ esp-idf
    # build they don't propagate, but the component REQUIRE (below) covers it.
    cg.add_build_flag(f"-I{ml_include}")
    cg.add_build_flag(f"-I{ml_src}")

    # Wire the vendored microlink ESP-IDF components into the build via
    # ESPHome's official add_idf_component() with a local `path`. This replaces
    # the previous approach — a generated patch_cmake.py registered through
    # `extra_scripts` in platformio.ini that appended EXTRA_COMPONENT_DIRS — which
    # the ESPHome 2026.7 build_gen rewrite silently stopped honoring (the esp-idf
    # build no longer routes component options through platformio.ini), so
    # <microlink.h> could not be found (issue #28). add_idf_component registers
    # each local path as a managed component that ESPHome's main REQUIREs, so the
    # headers resolve; its signature is identical on 2026.6.x and 2026.7, so this
    # works across both. wireguard_lwip is microlink's nested dependency and is
    # added as its own component so microlink's REQUIRES(wireguard_lwip) resolves.
    add_idf_component(
        name="wireguard_lwip", path=f"{ml_base}/components/wireguard_lwip"
    )
    add_idf_component(name="microlink", path=ml_base)

import os
import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.const import (
    CONF_ID,
    STATE_CLASS_MEASUREMENT,
)
from esphome.components.esp32 import (
    add_idf_component,
    add_idf_sdkconfig_option,
    include_builtin_idf_component,
    request_http_client,
    request_tls,
    require_certificate_bundle,
)
from esphome.components import binary_sensor, text_sensor, sensor

CODEOWNERS = ["@esphome-tailscale"]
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
        cv.Required(CONF_DERP_HOST): _host_name,
        cv.Optional(CONF_DERP_IPV4, default=""): cv.Any(cv.one_of(""), cv.ipv4address),
        cv.Optional(CONF_DERP_PORT, default=443): cv.port,
        # Local label for the relay; never on the wire for an embedded relay.
        cv.Optional(CONF_REGION_ID, default=900): cv.int_range(min=1, max=65535),
    }
)


def _validate_tailcat(config):
    if CONF_TAILCAT not in config:
        return config
    for other in (CONF_LOGIN_SERVER, CONF_AUTH_KEY):
        if config.get(other):
            raise cv.Invalid(f"tailcat runs without a control plane: remove {other}")
    if CONF_DERP_REGION in config or config[CONF_NETCHECK_OVERRIDE]:
        raise cv.Invalid("tailcat uses its own relay: remove derp_region and netcheck_override")
    allow = config[CONF_TAILCAT][CONF_ALLOW]
    if len(set(allow)) != len(allow):
        raise cv.Invalid("tailcat allow: the same key is listed twice")
    if len(allow) > config[CONF_MAX_PEERS]:
        raise cv.Invalid("tailcat allow: more keys than max_peers, so some clients could never connect")
    return config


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
            # esphome-tailcat: optional. Leave it out to enter the key on the web page
            # (or the "VPN Auth Key Override" entity); it is then stored on the device, not in the firmware.
            cv.Optional(CONF_AUTH_KEY, default=""): cv.string,
            cv.Optional(CONF_HOSTNAME, default=""): cv.string,
            cv.Optional(CONF_MAX_PEERS, default=16): cv.int_range(min=1, max=64),
            cv.Optional(CONF_LOGIN_SERVER, default=""): cv.string,
            # esphome-tailcat: telemetry is off unless `disable_telemetry: false` is set (upstream: on).
            cv.Optional(CONF_DISABLE_TELEMETRY, default=True): cv.boolean,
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
            # esphome-tailcat: Tailcat server mode instead of Tailscale (see docs/upstream.md).
            cv.Optional(CONF_TAILCAT): TAILCAT_SCHEMA,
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
        cg.add(var.set_login_server(config[CONF_LOGIN_SERVER]))

    cg.add(var.set_netcheck_override(config[CONF_NETCHECK_OVERRIDE]))
    cg.add(var.set_derp_tls_verify(config[CONF_DERP_TLS_VERIFY]))
    if CONF_DERP_REGION in config:
        cg.add(var.set_derp_region(config[CONF_DERP_REGION]))
    cg.add(
        var.set_netcheck_override_threshold(
            config[CONF_NETCHECK_OVERRIDE_THRESHOLD].total_milliseconds
        )
    )

    if CONF_TAILCAT in config:
        tc = config[CONF_TAILCAT]
        ipv4 = str(tc[CONF_DERP_IPV4]) if tc[CONF_DERP_IPV4] else ""
        cg.add(var.set_tailcat_relay(tc[CONF_DERP_HOST], ipv4, tc[CONF_DERP_PORT], tc[CONF_REGION_ID]))
        for key in tc[CONF_ALLOW]:
            cg.add(var.add_tailcat_allow_key(list(bytes.fromhex(key))))
        # Replies to clients (fd7a:115c:a1e0::/48, a different /64 each) need the IPv6 route hook
        # in microlink's ml_tailcat.c.
        add_idf_sdkconfig_option("CONFIG_LWIP_HOOK_IP6_ROUTE_CUSTOM", True)

    cg.add(var.set_telemetry_disabled(config[CONF_DISABLE_TELEMETRY]))
    cg.add(var.set_ipn_version(config[CONF_IPN_VERSION]))
    # esphome-tailcat: the telemetry sender (and the esp_http_client it needs, ~tens of KB of
    # flash) is only compiled in when `disable_telemetry: false` is set.
    if not config[CONF_DISABLE_TELEMETRY]:
        cg.add_define("USE_TAILSCALE_TELEMETRY")
        request_http_client()
    # The client talks TLS itself (esp-tls for the control server and the key fetch, mbedTLS for
    # DERP) and verifies certificates against the bundle. ESPHome compiles the mbedTLS TLS stack
    # out unless something asks for it; the telemetry HTTP client used to do that by accident.
    request_tls()
    require_certificate_bundle()

    # microlink sizes the static `ml_peer_t peers[ML_MAX_PEERS]` array at compile
    # time from CONFIG_ML_MAX_PEERS (default 16), and microlink_init() clamps the
    # runtime config to that compile-time ceiling. Propagate the YAML value into
    # sdkconfig so the compiled ceiling matches the runtime intent.
    add_idf_sdkconfig_option("CONFIG_ML_MAX_PEERS", config[CONF_MAX_PEERS])

    # esphome-tailcat: microlink's optional HTTP configuration server (unauthenticated POST
    # endpoints for WiFi credentials, auth key and restart) is off by default; pin it off so a
    # stray sdkconfig can never compile it in. Use the ESPHome entities / web page instead.
    add_idf_sdkconfig_option("CONFIG_ML_ENABLE_CONFIG_HTTPD", False)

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
    # esphome-tailcat: only when the YAML has no `psram:` block. With one (for example an ESP32-C5 with
    # quad PSRAM) ESPHome's psram component already sets these, and forcing octal mode here would
    # contradict it.
    from esphome.core import CORE

    if "psram" not in CORE.config:
        add_idf_sdkconfig_option("CONFIG_SPIRAM", True)
        add_idf_sdkconfig_option("CONFIG_SPIRAM_IGNORE_NOTFOUND", True)
        add_idf_sdkconfig_option("CONFIG_SPIRAM_MODE_OCT", True)
        add_idf_sdkconfig_option("CONFIG_SPIRAM_SPEED_80M", True)
    add_idf_sdkconfig_option("CONFIG_LWIP_IP_FORWARD", True)
    add_idf_sdkconfig_option("CONFIG_LWIP_IPV6", True)
    add_idf_sdkconfig_option("CONFIG_LWIP_CHECK_THREAD_SAFETY", False)
    add_idf_sdkconfig_option("CONFIG_LWIP_MAX_SOCKETS", 24)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_CERTIFICATE_BUNDLE", True)
    # esphome-tailcat: the common-roots bundle (Let's Encrypt, DigiCert, ...) instead of every
    # root: roughly 100 KB less flash. Tailscale's control and DERP servers use Let's Encrypt.
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_DEFAULT_FULL", False)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_DEFAULT_CMN", True)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_CHACHAPOLY_C", True)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_CHACHA20_C", True)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_POLY1305_C", True)
    add_idf_sdkconfig_option("CONFIG_MBEDTLS_HKDF_C", True)

    # ESPHome defaults CONFIG_LOG_MAXIMUM_LEVEL to ERROR (1), which compiles
    # out all ESP_LOGI/ESP_LOGW calls at the preprocessor level. Raise to INFO
    # so the runtime debug log switch can enable microlink logs via esp_log_level_set().
    # esphome-tailcat: WARN, not INFO. Every ESP_LOGI string in the bundled libraries is
    # otherwise kept in flash; the "VPN Debug Log" switch therefore only adds warnings.
    add_idf_sdkconfig_option("CONFIG_LOG_MAXIMUM_LEVEL_ERROR", False)
    add_idf_sdkconfig_option("CONFIG_LOG_MAXIMUM_LEVEL_WARN", True)

    # esphome-tailcat: no per-tag runtime log level table (upstream enables it for the VPN Debug
    # Log switch, which only adds warnings at the WARN compile-time level anyway); ESPHome's
    # default CONFIG_LOG_TAG_LEVEL_IMPL_NONE makes esp_log_level_set() a no-op.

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

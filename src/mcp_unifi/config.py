"""Validated, env-driven configuration for mcp-unifi.

Loads values from environment variables (and a ``.env`` file when present),
validates types/ranges, and refuses to start in real mode without the bits it
needs to talk to a gateway. Stub mode requires no gateway settings at all.

v0.5 introduces multi-controller support. Sources of controller config, in
priority order:

  1. ``MCP_UNIFI_CONTROLLERS_FILE`` — YAML file with a list of named
     controllers. Used for >1 controller.
  2. Legacy single-controller env vars (``UNIFI_HOST``, ``UNIFI_API_KEY``,
     etc.) — auto-promoted to ``controllers=[ControllerConfig(name="default",
     ...)]``. Backward-compat path; existing 0.4.x deployments keep working
     unchanged.
  3. ``stub_mode=True`` with no controller config — synthesizes a single
     ``default`` stub controller so the server can boot.

Real mode with no controller config from any source is a hard validation
error.

Every secret (``api_key``, ``access_api_key``, ``os_password``, the HTTP
bearer tokens) also accepts a file-backed form (``api_key_file`` and so on,
``UNIFI_API_KEY_FILE`` / ``MCP_UNIFI_AUTH_TOKEN_FILE`` in the environment) for
Docker and Kubernetes secret mounts. The value form keeps working; the file
form is opt-in and, per ADR 0007, carries the hardened defaults inside it: a
controller configured by ``api_key_file`` verifies TLS unless told not to.
Design credit: the ``_default_tls_policy`` validator in PR #154 by
@Taltos-ch (Taltos GmbH).
"""

from __future__ import annotations

import difflib
import logging
import os
import re
import ssl
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml
from dotenv import dotenv_values
from pydantic import (
    AliasChoices,
    BaseModel,
    Field,
    PrivateAttr,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

from mcp_unifi import tls

# Duplicated (intentionally) from dispatcher.KNOWN_MODULES to keep config a
# leaf module — importing dispatcher here would risk a circular via
# mcp_unifi.clients.*. The two must stay in sync; test_scoping.py's
# test_scope_names_match_known_modules enforces it.
_KNOWN_MODULE_SCOPES: frozenset[str] = frozenset({"network", "protect", "access"})

logger = logging.getLogger(__name__)

#: Where the deprecation schedule for the legacy configuration shape is
#: written down. Named in the startup warning so an operator reads the
#: dated path rather than a bare "deprecated".
ADR_0007 = (
    "docs/decisions/0007-hardening-is-opt-in-unless-the-hole-has-no-legitimate-configuration.md"
)


def _path_or_none(path: Path | None) -> str | None:
    """Render an optional path for the startup line."""
    return str(path) if path else None


#: ``(value field, file field)`` pairs on :class:`ControllerConfig` that
#: accept a file-backed alternative. The file wins when both are set.
_CONTROLLER_SECRET_FILES: tuple[tuple[str, str], ...] = (
    ("api_key", "api_key_file"),
    ("access_api_key", "access_api_key_file"),
    ("os_password", "os_password_file"),
)


#: Where a person creates the key, as the UniFi console names it.
_CREATE_KEY = "Settings, Control Plane, Integrations, Create API Key on the gateway"

#: A character an HTTP header cannot carry. A key holding one never worked:
#: httpx refused the request, and its message quoted the key.
_NOT_HEADER_SAFE = re.compile(r"[^\t\x20-\x7e]")


def _secret_text(value: Any) -> Any:
    """Strip the whitespace a copy and paste adds around a key. Not for passwords."""
    if isinstance(value, SecretStr):
        return SecretStr(value.get_secret_value().strip())
    return value.strip() if isinstance(value, str) else value


def _configured_path(path: Path, label: str) -> Path:
    """Refuse a file setting that is present but blank.

    ``UNIFI_API_KEY_FILE=`` with no value reads as ``Path("")``, which prints
    as ``.``. It is refused rather than treated as unset: for a pin or a
    policy file, "unset" would mean running without the protection.
    """
    if path == Path():
        raise ValueError(f"{label} is set but empty. Give it a file path, or remove the setting.")
    return path


def escape_control(text: str) -> str:
    """``text`` with line breaks, terminal codes and other control characters escaped."""
    return "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in text)


def host_problem(host: str) -> str | None:
    """Say why ``host`` cannot be a gateway address, or ``None`` when it can.

    The text never quotes the value: a pasted URL can carry a password.
    """
    bare = "give only the address, for example 192.168.1.1 or unifi.example.com"
    if not host:
        return f"is empty; {bare}"
    if "://" in host:
        return f"starts with a URL scheme; UniFi consoles are always dialled over HTTPS, so {bare}"
    if "@" in host:
        return f"contains '@'; {bare}"
    if "/" in host:
        return f"contains a path; {bare}"
    if host.startswith("["):
        return None if host.endswith("]") else "contains a port; move it to the port setting"
    if host.count(":") > 1:
        return "is an IPv6 address without brackets; write it as [2001:db8::1]"
    if ":" in host:
        return "contains a port; move it to the port setting"
    if any(ch.isspace() or ch in "<>?#%\\\"'" for ch in host):
        return f"contains a character no host name has; {bare}"
    try:
        httpx.URL(f"https://{host}")
    except httpx.InvalidURL:
        return f"is not a valid address; {bare}"
    return None


class ControllerConfig(BaseModel):
    """One UniFi controller endpoint.

    Multiple ``ControllerConfig`` instances live in ``Settings.controllers`` and
    are addressed by ``name`` from tool calls (e.g. ``controller="home"``).

    The ``access_*`` fields are optional and only consulted when the Access
    module is enabled. They describe the UniFi Access hub, which often runs
    on a separate IP / port (default ``12445``) with its own API key. If the
    hub is reachable on the same host as the gateway, set ``access_host`` to
    the same value and ``access_api_key`` to the Access-specific key.
    """

    name: str = Field(description="Stable identifier used by tools (e.g. 'default', 'home').")
    host: str = Field(description="UniFi gateway IP or hostname.")
    api_key: SecretStr = Field(
        repr=False,
        description=(
            "API key. Wrapped in SecretStr; never logged. Either this or "
            "api_key_file must be set; when both are set, api_key_file wins."
        ),
    )
    api_key_file: Path | None = Field(
        default=None,
        description=(
            "Path to a file whose contents are the API key (a Docker or "
            "Kubernetes secret mount). Read once at startup; a missing, empty "
            "or unreadable file fails startup. Takes precedence over api_key "
            "when both are set, and turns verify_ssl on by default (ADR 0007)."
        ),
    )
    port: int = Field(default=443, ge=1, le=65535)
    site: str = Field(default="default")
    verify_ssl: bool = Field(
        default=False,
        description=(
            "Verify the gateway's TLS certificate. False by default (ADR 0003: "
            "consoles ship a self-signed certificate for an IP), except that a "
            "controller configured with api_key_file defaults to true (ADR "
            "0007). An explicit value always wins over either default. A "
            "controller with pinned_cert verifies against that pin instead."
        ),
    )
    pinned_cert: Path | None = Field(
        default=None,
        description=(
            "Path to the console's own certificate in PEM, recorded with "
            "mcp-unifi-pin-cert. When set it is the ONLY trust anchor for this "
            "controller: the console must present exactly that certificate, "
            "hostname matching is off because the pin is the identity, and a "
            "mismatch fails every request closed. Turns verify_ssl on; setting "
            "verify_ssl: false alongside it is a contradiction and fails startup. "
            "Applies to the Network, Protect and console-session clients on this "
            "host; the Access hub is a separate host and keeps verify_ssl."
        ),
    )
    protect_api: Literal["internal", "integration"] = Field(
        default="internal",
        description=(
            "Protect API surface. 'internal' uses /proxy/protect/api (existing "
            "behavior); 'integration' uses /proxy/protect/integration/v1 for "
            "UniFi OS 5.x API keys. The Integration API exposes cameras and "
            "snapshots but not event/recording endpoints."
        ),
    )
    write_api: Literal["auto", "private"] = Field(
        default="auto",
        description=(
            "Network write surface for networks and WLANs. 'auto' sends a write "
            "through the official Integration API (/proxy/network/integration/v1) "
            "when the payload maps onto it exactly, and falls back to the private "
            "API when it does not, when the console rejects it with a 4xx, or "
            "when the route is absent on older firmware. 'private' keeps every "
            "write on the private API. See ADR 0008."
        ),
    )

    access_host: str = Field(
        default="",
        description="UniFi Access hub host. Empty disables the Access backend for this controller.",
    )
    access_api_key: SecretStr | None = Field(
        repr=False,
        default=None,
        description="UniFi Access API key (separate from the Network API key).",
    )
    access_api_key_file: Path | None = Field(
        default=None,
        description="Path to a file containing the Access API key. Wins over access_api_key.",
    )
    access_port: int = Field(default=12445, ge=1, le=65535)

    # UniFi OS console-session credentials. Separate from ``api_key`` on
    # purpose: the Network API key authenticates the Network application
    # *through* the UniFi OS proxy, but does NOT authenticate UniFi OS's own
    # ``/api/*`` endpoints (verified live — those answer 401 with a valid
    # Network key). Optional; console-session tools degrade with a clear
    # "not configured" message when these are absent.
    os_username: str = Field(
        default="",
        description="UniFi OS console local-admin username. Empty disables console-session tools.",
    )
    os_password: SecretStr | None = Field(
        repr=False,
        default=None,
        description="UniFi OS console local-admin password. Wrapped in SecretStr; never logged.",
    )
    os_password_file: Path | None = Field(
        default=None,
        description=(
            "Path to a file containing the UniFi OS console password. Wins over "
            "os_password. The username is not a secret and has no file form."
        ),
    )

    #: Keys of this controller's YAML entry that are not settings, so were ignored.
    _unknown_fields: tuple[str, ...] = PrivateAttr(default=())

    #: Key setting to the reason it was set aside (:func:`set_aside_unsendable_keys`).
    _keys_set_aside: dict[str, str] = PrivateAttr(default_factory=dict)

    @property
    def api_key_problem(self) -> str | None:
        """Why this controller's ``api_key`` was set aside, or ``None``. Never the key."""
        reason = self._keys_set_aside.get("api_key")
        return reason and f"controller '{self.name}' api_key (UNIFI_API_KEY) {reason}"

    @field_validator("host", "access_host", mode="before")
    @classmethod
    def _tidy_host(cls, value: Any) -> Any:
        """Accept an address copied from the browser: ``https://192.168.1.1/``.

        Only the parts with one possible meaning are dropped. Anything else
        is left as it is and reported by :func:`config_mistakes`.
        """
        if not isinstance(value, str):
            return value
        value = value.strip()
        if value.lower().startswith("https://"):
            value = value[len("https://") :]
        return value.rstrip("/")

    @field_validator("api_key", "access_api_key", mode="before")
    @classmethod
    def _tidy_key(cls, value: Any) -> Any:
        return _secret_text(value)

    @model_validator(mode="before")
    @classmethod
    def _resolve_secret_files(cls, data: Any) -> Any:
        """Resolve every ``*_file`` secret and apply the file-backed TLS default.

        Runs before field validation on purpose: the value fields keep their
        types, ``api_key`` stays required, and every consumer keeps calling
        ``api_key.get_secret_value()`` unchanged. A file that is missing,
        empty or unreadable raises here, which surfaces as a validation error
        naming the controller and the field.

        ``verify_ssl`` left unset (absent or ``None``) resolves to ``True``
        when ``api_key_file`` is set and ``False`` otherwise, so opting into
        the file-backed shape does not require opting into each of its parts.
        That is corollary 1 of ADR 0007, and the validator it adopts is
        ``_default_tls_policy`` from PR #154 by @Taltos-ch.
        """
        if not isinstance(data, dict):
            return data
        resolved: dict[str, Any] = dict(data)
        name = resolved.get("name", "?")
        for path_field in (
            *(file_field for _, file_field in _CONTROLLER_SECRET_FILES),
            "pinned_cert",
        ):
            if resolved.get(path_field) is not None:
                resolved[path_field] = _configured_path(
                    Path(resolved[path_field]).expanduser(), f"controller '{name}' {path_field}"
                )
        for value_field, file_field in _CONTROLLER_SECRET_FILES:
            path = resolved.get(file_field)
            if path is not None:
                label = f"controller '{name}' {file_field}"
                resolved[value_field] = tls.read_text_file(path, label).strip()
        if resolved.get("verify_ssl") is None:
            resolved["verify_ssl"] = (
                resolved.get("api_key_file") is not None or resolved.get("pinned_cert") is not None
            )
        return resolved

    #: The pin's DER bytes, read once at validation. Everything that needs
    #: the pin afterwards (the fingerprint on the startup line, the TLS
    #: context every client shares) derives from these bytes, so what was
    #: checked at boot is exactly what is enforced.
    _pinned_der: bytes | None = PrivateAttr(default=None)
    _pinned_context: ssl.SSLContext | None = PrivateAttr(default=None)

    @model_validator(mode="after")
    def _check_pinned_cert(self) -> ControllerConfig:
        """Fail startup on a pin that cannot be loaded or that contradicts verify_ssl.

        The pin is read and parsed here rather than at first request so a
        controller never boots configured for a pin it cannot honour. A
        pinned controller with ``verify_ssl: false`` is refused outright: the
        two settings name opposite intents and picking one silently is the
        shape ADR 0003 rejects.
        """
        if self.pinned_cert is None:
            return self
        self._pinned_der = tls.load_pinned_cert(
            self.pinned_cert, f"controller '{self.name}' pinned_cert"
        )
        if not self.verify_ssl:
            raise ValueError(
                f"controller '{self.name}': pinned_cert is set but verify_ssl is false. "
                f"A pin means verify against this certificate; remove one of the two."
            )
        return self

    @property
    def tls_verify(self) -> bool | ssl.SSLContext:
        """What the HTTP clients pass as ``verify``.

        A pinned controller gets one context, built on first use from the
        bytes the validator loaded and shared by every client for this
        controller (httpx never mutates a ``verify=`` context); anything
        else gets the plain ``verify_ssl`` flag.
        """
        if self._pinned_der is None:
            return self.verify_ssl
        if self._pinned_context is None:
            self._pinned_context = tls.build_pinned_context(self._pinned_der)
        return self._pinned_context

    @property
    def pinned_cert_sha256(self) -> str | None:
        """SHA-256 of the pinned certificate, or ``None``. Public material, safe to log."""
        if self._pinned_der is None:
            return None
        return tls.fingerprint_sha256(self._pinned_der)


class Settings(BaseSettings):
    """Runtime configuration for the MCP UniFi server.

    All fields can be overridden via environment variables. Names map 1:1 with
    the env var names (case-insensitive). Pydantic validates them at startup.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        populate_by_name=True,
    )

    # ------------------------------------------------------------------
    # Mode toggle
    # ------------------------------------------------------------------
    stub_mode: bool = Field(
        default=True,
        description=(
            "If True, the server returns mock data from an in-memory state "
            "machine. If False, it talks to a real UniFi gateway."
        ),
    )
    #: Which setting supplied real controller config, when one did: the
    #: controllers file or ``UNIFI_HOST`` plus a key. ``None`` when the
    #: controllers were synthesised for stub mode or passed in directly.
    #: Read through :attr:`stub_mode_hides_gateway`.
    _gateway_config_source: str | None = PrivateAttr(default=None)

    # ------------------------------------------------------------------
    # Read-only write gate (v0.21.0+)
    # ------------------------------------------------------------------
    readonly: bool = Field(
        default=False,
        validation_alias=AliasChoices("MCP_UNIFI_READONLY", "readonly"),
        description=(
            "If True, every tool that changes state is hidden from tools/list "
            "and refused on tools/call. Defense in depth on top of a read-only "
            "UniFi API key: the key is the authority, this makes the server "
            "unable to try. Default False so existing deployments are "
            "unaffected. Env var: MCP_UNIFI_READONLY."
        ),
    )
    # Approval for high and critical risk tools (ADR 0014).
    approval: Literal["elicit", "token"] = Field(
        default="token",
        validation_alias=AliasChoices("MCP_UNIFI_APPROVAL", "approval"),
        description=(
            "How a high or critical risk change gets approved. 'token' (default) "
            "keeps the preview and confirm_destructive_action handshake; the "
            "same agent can complete it, so it is ceremony, not consent "
            "(ADR 0004), and the server logs that once at startup. "
            "'elicit' (opt-in) asks the person through the MCP "
            "client before the change runs and refuses on decline, cancel, "
            "timeout, or a client that cannot ask. "
            "Env var: MCP_UNIFI_APPROVAL."
        ),
    )

    # ------------------------------------------------------------------
    # Default controller (issue #124, item 5)
    # ------------------------------------------------------------------
    default_controller: str = Field(
        default="",
        validation_alias=AliasChoices("MCP_UNIFI_DEFAULT_CONTROLLER", "default_controller"),
        description=(
            "Name of the controller a tool call targets when it omits "
            "``controller`` and no controller is literally named 'default'. "
            "With exactly one controller configured it is used automatically; "
            "with several, this must name one or every call has to pass "
            "``controller=`` explicitly. Deliberately no silent 'first in the "
            "list' fallback: a forgotten argument on a multi-site deployment "
            "must not write to whichever site happens to be listed first. "
            "Env var: MCP_UNIFI_DEFAULT_CONTROLLER."
        ),
    )

    # ------------------------------------------------------------------
    # Response shaping
    # ------------------------------------------------------------------
    compact_responses: bool = Field(
        default=False,
        validation_alias=AliasChoices("MCP_UNIFI_COMPACT_RESPONSES", "compact_responses"),
        description=(
            "If True, a client that negotiated MCP 2025-06-18 or later gets a "
            "one-line summary as the text block and the data only in "
            "structuredContent. Saves tokens on a host that feeds "
            "structuredContent to the model. Leave False for Claude Desktop "
            "and any host that shows the model only the text block: there "
            "the summary would be all the model sees (issue #226). "
            "Env var: MCP_UNIFI_COMPACT_RESPONSES."
        ),
    )
    force_full_text_responses: bool = Field(
        default=False,
        # FORCE_FULL_TEXT_RESPONSES is the name 0.19.0 shipped (the field had
        # no alias, so pydantic-settings bound the bare field name). It keeps
        # working; the prefixed name is the documented one.
        validation_alias=AliasChoices(
            "MCP_UNIFI_FORCE_FULL_TEXT_RESPONSES",
            "FORCE_FULL_TEXT_RESPONSES",
            "force_full_text_responses",
        ),
        description=(
            "If True, every client gets the tool's JSON text exactly as the "
            "tool returned it and no parsed structuredContent, whatever it "
            "negotiated. Wins over MCP_UNIFI_COMPACT_RESPONSES. For a client "
            "that mishandles structuredContent altogether. "
            "Env var: MCP_UNIFI_FORCE_FULL_TEXT_RESPONSES."
        ),
    )

    # ------------------------------------------------------------------
    # Multi-controller config
    # ------------------------------------------------------------------
    controllers_file: Path | None = Field(
        default=None,
        # The documented env var is MCP_UNIFI_CONTROLLERS_FILE (README, the
        # configuration reference, the multi-site guide, server.json). The
        # field name alone bound only the bare CONTROLLERS_FILE, so the
        # documented spelling was silently dropped by ``extra="ignore"`` and a
        # multi-site deployment fell through to the legacy single-controller
        # vars, or to "real mode + no config". Reported live in #124.
        validation_alias=AliasChoices("MCP_UNIFI_CONTROLLERS_FILE", "controllers_file"),
        description=(
            "Optional YAML file describing one or more controllers. Used "
            "when running against >1 site. See ControllerConfig for fields. "
            "Env var: MCP_UNIFI_CONTROLLERS_FILE."
        ),
    )
    policy_file: Path | None = Field(
        default=None,
        validation_alias=AliasChoices("MCP_UNIFI_POLICY_FILE", "policy_file"),
        description=(
            "Optional YAML file of per-client rules: which controllers each "
            "client may target, its highest risk tier, and tool allow and deny "
            "lists. Unset means no policy layer at all. Loaded and checked by "
            "mcp_unifi.policy when the server is built; any problem refuses "
            "startup (ADR 0015). Env var: MCP_UNIFI_POLICY_FILE."
        ),
    )
    #: Populated by ``_assemble_controllers`` after model construction. Not
    #: bound directly to an env var — it's derived from one of three sources
    #: (YAML file, legacy env vars, or stub default). Tools read this list
    #: via the dispatcher (Step 3).
    controllers: list[ControllerConfig] = Field(default_factory=list)

    # ------------------------------------------------------------------
    # Legacy single-controller gateway connection
    # (deprecated v0.5; keep through v0.x for backward compat.
    # Removal is a v1.x decision, not a v0.5 decision.)
    # ------------------------------------------------------------------
    unifi_host: str = Field(default="", description="UniFi gateway IP or hostname (legacy).")
    unifi_port: int = Field(default=443, ge=1, le=65535)
    unifi_site: str = Field(default="default")
    unifi_api_key: str = Field(default="", repr=False)
    unifi_api_key_file: Path | None = Field(
        default=None,
        description=(
            "Path to a file containing the local API key (legacy). Promoted onto "
            "api_key_file; wins over UNIFI_API_KEY when both are set. Env var: "
            "UNIFI_API_KEY_FILE."
        ),
    )
    unifi_verify_ssl: bool | None = Field(
        default=None,
        description=(
            "Legacy verify_ssl. Unset resolves per controller: false, or true "
            "when UNIFI_API_KEY_FILE is set (ADR 0007). Env var: UNIFI_VERIFY_SSL."
        ),
    )
    unifi_protect_api: Literal["internal", "integration"] = Field(default="internal")
    unifi_write_api: Literal["auto", "private"] = Field(
        default="auto",
        description="Legacy write_api for the single-controller env. Env var: UNIFI_WRITE_API.",
    )
    unifi_pinned_cert: Path | None = Field(
        default=None,
        description=(
            "Path to the console's certificate in PEM, from mcp-unifi-pin-cert "
            "(legacy). Promoted onto pinned_cert. Env var: UNIFI_PINNED_CERT."
        ),
    )

    # ------------------------------------------------------------------
    # Legacy single-controller UniFi Access connection (v0.10+).
    # Promoted onto the ``default`` controller's ``access_*`` fields by
    # ``_assemble_controllers`` when set. Set ``unifi_access_host`` and
    # ``unifi_access_api_key`` to enable the Access backend without
    # writing a controllers YAML file.
    # ------------------------------------------------------------------
    unifi_access_host: str = Field(
        default="",
        description="UniFi Access hub host. Empty disables Access for the legacy controller.",
    )
    unifi_access_api_key: str = Field(
        repr=False,
        default="",
        description="UniFi Access API key (legacy). Promoted onto ControllerConfig.access_api_key.",
    )
    unifi_access_api_key_file: Path | None = Field(
        default=None,
        description=(
            "Path to a file containing the Access API key (legacy). Promoted onto "
            "access_api_key_file. Env var: UNIFI_ACCESS_API_KEY_FILE."
        ),
    )
    unifi_access_port: int = Field(default=12445, ge=1, le=65535)

    # ------------------------------------------------------------------
    # Legacy single-controller UniFi OS console credentials (v0.18+).
    # Promoted onto the ``default`` controller's ``os_*`` fields. Optional:
    # without them the console-session tools return a clear configuration
    # error, and the two-layer health verdict still works (it needs only the
    # Network API key plus unauthenticated console endpoints).
    # ------------------------------------------------------------------
    unifi_os_username: str = Field(
        default="",
        description="UniFi OS console username (legacy). Promoted onto os_username.",
    )
    unifi_os_password: str = Field(
        repr=False,
        default="",
        description="UniFi OS console password (legacy). Promoted onto os_password.",
    )
    unifi_os_password_file: Path | None = Field(
        default=None,
        description=(
            "Path to a file containing the UniFi OS console password (legacy). "
            "Promoted onto os_password_file. Env var: UNIFI_OS_PASSWORD_FILE."
        ),
    )

    # ------------------------------------------------------------------
    # IoT defaults (used by create_iot_network)
    # ------------------------------------------------------------------
    iot_subnet_template: str = Field(
        default="10.0.{vlan_id}.0/24",
        description="Subnet template; {vlan_id} is substituted at call time.",
    )
    iot_dhcp_start_offset: int = Field(default=100, ge=2, le=254)
    iot_dhcp_stop_offset: int = Field(default=200, ge=2, le=254)

    # ------------------------------------------------------------------
    # MCP server settings
    # ------------------------------------------------------------------
    mcp_transport: Literal["stdio", "streamable-http"] = Field(
        default="streamable-http",
        description=(
            "MCP transport. 'stdio' for Claude Desktop / per-session "
            "subprocess installs (uvx, pipx). 'streamable-http' (default) "
            "for the long-running container, multi-client homelab pattern."
        ),
    )
    mcp_host: str = Field(default="0.0.0.0")
    mcp_port: int = Field(default=3714, ge=1, le=65535)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(default="INFO")
    log_format: Literal["json", "text"] = Field(
        default="json",
        description="Structured JSON logs (production) or human-readable text.",
    )

    # ------------------------------------------------------------------
    # HTTP transport authentication (v0.9.0+)
    # ------------------------------------------------------------------
    auth_tokens: str = Field(
        repr=False,
        default="",
        validation_alias=AliasChoices("MCP_UNIFI_AUTH_TOKENS", "auth_tokens"),
        description=(
            "Bearer tokens for HTTP transport. Comma-separated. Each entry "
            "is one of: a bare token (assigned client_id 'client-N', all "
            "modules allowed); 'client_id:token' (named client, all modules "
            "allowed); or 'client_id:token:module1|module2' (named client "
            "scoped to specific modules — known modules are 'network', "
            "'protect', 'access'; '*' means all). The pipe separator is "
            "used because comma is already the entry delimiter. Ignored on "
            "stdio. Env var: MCP_UNIFI_AUTH_TOKENS."
        ),
    )
    auth_token_file: Path | None = Field(
        default=None,
        validation_alias=AliasChoices("MCP_UNIFI_AUTH_TOKEN_FILE", "auth_token_file"),
        description=(
            "Path to a file holding bearer tokens for HTTP transport (a Docker "
            "or Kubernetes secret mount). The file holds either one bare token, "
            "named by MCP_UNIFI_CLIENT_ID, or the same comma-separated grammar "
            "as MCP_UNIFI_AUTH_TOKENS. Its entries are added alongside whatever "
            "MCP_UNIFI_AUTH_TOKENS defines; the two combine. Read once at "
            "startup; a missing, empty or unreadable file fails startup. "
            "Ignored on stdio. Env var: MCP_UNIFI_AUTH_TOKEN_FILE."
        ),
    )
    client_id: str = Field(
        default="",
        validation_alias=AliasChoices("MCP_UNIFI_CLIENT_ID", "client_id"),
        description=(
            "Client name for a bare token in MCP_UNIFI_AUTH_TOKEN_FILE, exactly "
            "as the inline 'client_id:token' form names one. Full module "
            "access; a scoped file-backed client writes the "
            "'client_id:token:modules' form into the file instead. Requires "
            "MCP_UNIFI_AUTH_TOKEN_FILE. Env var: MCP_UNIFI_CLIENT_ID."
        ),
    )
    auth_required: bool = Field(
        default=True,
        validation_alias=AliasChoices("MCP_UNIFI_AUTH_REQUIRED", "auth_required"),
        description=(
            "If True (default), HTTP transport refuses to start without "
            "auth_tokens. Set False to opt out (NOT RECOMMENDED for any "
            "deployment beyond a single-host trusted boundary). Ignored on stdio. "
            "Env var: MCP_UNIFI_AUTH_REQUIRED."
        ),
    )

    @property
    def auth_token_map(self) -> dict[str, dict[str, Any]]:
        """Parse ``auth_tokens`` into the dict shape FastMCP's StaticTokenVerifier expects.

        Returns ``{token: {"client_id": str, "scopes": []}}``. Empty if no
        tokens configured. Each entry in the CSV is one of:

        * ``token`` — bare, client_id auto-assigned ``client-N``.
        * ``client_id:token`` — named client, all modules allowed.
        * ``client_id:token:module1|module2`` — named client, restricted to
          the listed modules (pipe-separated because comma is already the
          entry delimiter). ``*`` matches everything.

        Used by ``build_server`` to wire the auth provider. Per-client
        module allowlists live on :meth:`auth_client_scopes` alongside.
        """
        return {
            token: {"client_id": meta["client_id"], "scopes": []}
            for token, meta in self._auth_entries().items()
        }

    @property
    def auth_client_scopes(self) -> dict[str, set[str]]:
        """Return ``{client_id: allowed_modules}`` derived from ``auth_tokens``.

        A client with ``{"*"}`` (or a bare/2-part token) may call every tool
        the server registered. A client with a concrete set like
        ``{"network", "protect"}`` sees only tools tagged with one of those
        modules on ``tools/list``, and calls to any other tool return an
        auth error. The scope map is consumed by
        :class:`mcp_unifi.scoping.ScopeMiddleware`.
        """
        return {
            meta["client_id"]: meta["allowed_modules"] for meta in self._auth_entries().values()
        }

    @property
    def auth_positional_client_ids(self) -> set[str]:
        """Client ids the parser assigned by position (``client-N``), not the operator.

        A bare token gets ``client-<index>`` from where it sits in the combined
        token list, so the id moves when a token is added, removed or
        reordered. Anything keyed on such an id from outside the token list
        (the policy file, ADR 0015) would then apply to a different client
        without a word, so :mod:`mcp_unifi.policy` refuses those keys.
        """
        return {meta["client_id"] for meta in self._auth_entries().values() if meta["positional"]}

    def _auth_file_fragment(self) -> str:
        """Return the CSV fragment ``auth_token_file`` contributes, or ``""``.

        A file with no ``:`` and no ``,`` is one bare token, named by
        ``client_id`` when that is set. Anything else is parsed with the
        ``MCP_UNIFI_AUTH_TOKENS`` grammar as-is, and ``client_id`` must then
        be empty: the file already carries its own names. The delimiter
        check on a bare token names the file, not an entry index, so the
        error points at the right variable.
        """
        if self.auth_token_file is None:
            if self.client_id.strip():
                raise ValueError(
                    "MCP_UNIFI_CLIENT_ID is set but MCP_UNIFI_AUTH_TOKEN_FILE is not; "
                    "the client name only applies to a file-backed token."
                )
            return ""
        contents = tls.read_text_file(
            _configured_path(self.auth_token_file, "MCP_UNIFI_AUTH_TOKEN_FILE"),
            "MCP_UNIFI_AUTH_TOKEN_FILE",
        ).strip()
        client_id = self.client_id.strip()
        if ":" in contents or "," in contents:
            if client_id:
                raise ValueError(
                    "MCP_UNIFI_CLIENT_ID names a bare token, but MCP_UNIFI_AUTH_TOKEN_FILE "
                    "already carries client names (it contains ':' or ','). Set one or the "
                    "other."
                )
            return contents
        if "|" in contents:
            raise ValueError(
                "MCP_UNIFI_AUTH_TOKEN_FILE: token value contains a reserved delimiter "
                "('|'). Use `openssl rand -hex 32` or another hex-only generator."
            )
        if not client_id:
            return contents
        if ":" in client_id or "," in client_id or "|" in client_id:
            raise ValueError("MCP_UNIFI_CLIENT_ID must not contain ':', ',' or '|'.")
        return f"{client_id}:{contents}"

    def _auth_entries(self) -> dict[str, dict[str, Any]]:
        """Parse ``auth_tokens`` plus ``auth_token_file`` once.

        Internal helper for the two properties above. The file fragment is
        appended after the inline entries, so inline bare tokens keep the
        ``client-N`` names they have always had.
        """
        raw = ",".join(
            part for part in (self.auth_tokens.strip(), self._auth_file_fragment()) if part
        )
        if not raw:
            return {}
        out: dict[str, dict[str, Any]] = {}
        seen_client_ids: set[str] = set()
        for idx, item in enumerate(raw.split(",")):
            item = item.strip()
            if not item:
                continue
            parts = item.split(":", 2)
            positional = len(parts) == 1
            if len(parts) == 1:
                client_id, token, scope_str = f"client-{idx}", parts[0].strip(), "*"
            elif len(parts) == 2:
                client_id = parts[0].strip()
                token = parts[1].strip()
                scope_str = "*"
            else:
                client_id = parts[0].strip()
                token = parts[1].strip()
                scope_str = parts[2].strip()
                if not scope_str:
                    raise ValueError(
                        f"MCP_UNIFI_AUTH_TOKENS entry {idx}: three-part form "
                        f"'client_id:token:scopes' has an empty scope list; "
                        f"use the two-part form 'client_id:token' for "
                        f"wildcard access."
                    )
            # No message below may quote parsed text: with the wrong
            # separator, what reads as a name or a scope is a token.
            # A client name may hold spaces; a token may not.
            if len(item.splitlines()) > 1 or any(ch.isspace() for ch in token):
                raise ValueError(
                    f"MCP_UNIFI_AUTH_TOKENS entry {idx} holds a line break, or a space "
                    f"in its token. Entries are separated by commas."
                )
            if not token:
                raise ValueError(f"MCP_UNIFI_AUTH_TOKENS entry {idx} is missing a token value")
            if not client_id:
                raise ValueError(f"MCP_UNIFI_AUTH_TOKENS entry {idx} has an empty client_id")
            # ``:`` and ``|`` are the parser's structural delimiters. A token
            # containing either would be silently reinterpreted (colon → treated
            # as ``token:scope`` splitting the wrong way; pipe → parsed as
            # a module boundary). ``openssl rand -hex 32`` produces hex-only
            # output that is safe; other generators must avoid these chars.
            if ":" in token or "|" in token:
                raise ValueError(
                    f"MCP_UNIFI_AUTH_TOKENS entry {idx}: token value contains a "
                    f"reserved delimiter (':' or '|'). Use `openssl rand -hex 32` "
                    f"or another hex-only generator."
                )
            if client_id in seen_client_ids:
                raise ValueError(
                    f"MCP_UNIFI_AUTH_TOKENS entry {idx} reuses client_id of an earlier entry"
                )
            if token in out:
                raise ValueError(
                    f"MCP_UNIFI_AUTH_TOKENS entry {idx} reuses a token already assigned "
                    f"to an earlier entry"
                )
            allowed = {m.strip() for m in scope_str.split("|") if m.strip()}
            if "*" in allowed:
                allowed = {"*"}
            else:
                # Fail closed on unknown scope names. A typo like
                # ``networks,protect`` would otherwise silently produce a
                # client that matches no tool (empty intersection), which
                # both hides misconfig from the operator and can lock a
                # client out of tools they were supposed to reach.
                unknown = allowed - _KNOWN_MODULE_SCOPES
                if unknown:
                    raise ValueError(
                        f"MCP_UNIFI_AUTH_TOKENS entry {idx}: {len(unknown)} unknown "
                        f"module scope(s). Known: "
                        f"{sorted(_KNOWN_MODULE_SCOPES)!r} or '*'."
                    )
            out[token] = {
                "client_id": client_id,
                "allowed_modules": allowed,
                "positional": positional,
            }
            seen_client_ids.add(client_id)
        return out

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    @field_validator("iot_subnet_template")
    @classmethod
    def _check_subnet_template(cls, v: str) -> str:
        if "{vlan_id}" not in v:
            raise ValueError("iot_subnet_template must contain the literal '{vlan_id}' placeholder")
        return v

    @model_validator(mode="after")
    def _check_dhcp_offsets(self) -> Settings:
        if self.iot_dhcp_stop_offset <= self.iot_dhcp_start_offset:
            raise ValueError("IOT_DHCP_STOP_OFFSET must be greater than IOT_DHCP_START_OFFSET")
        return self

    @model_validator(mode="after")
    def _assemble_controllers(self) -> Settings:
        """Build ``self.controllers`` from one of three sources, in priority order.

        Priority:
          (a) ``controllers_file`` (YAML)
          (b) legacy single-controller env vars (auto-promoted)
          (c) ``stub_mode=True`` default
          (d) real mode + no config → ValueError
        """
        # If callers passed `controllers=[...]` explicitly (e.g. tests), trust it
        # but still run uniqueness + non-empty checks below.
        # UNIFI_VERIFY_SSL left unset is passed through as "unset" so the
        # controller's own default (ADR 0003, or ADR 0007 with a key file)
        # applies; an explicit value is forwarded as given.
        legacy_tls: dict[str, Any] = (
            {} if self.unifi_verify_ssl is None else {"verify_ssl": self.unifi_verify_ssl}
        )
        if not self.controllers:
            if self.controllers_file is not None:
                self.controllers = _load_controllers_from_yaml(self.controllers_file)
                self._gateway_config_source = "MCP_UNIFI_CONTROLLERS_FILE"
            elif self.unifi_host and (self.unifi_api_key or self.unifi_api_key_file is not None):
                self._gateway_config_source = "UNIFI_HOST and an API key"
                self.controllers = [
                    ControllerConfig(
                        name="default",
                        host=self.unifi_host,
                        api_key=SecretStr(self.unifi_api_key),
                        api_key_file=self.unifi_api_key_file,
                        pinned_cert=self.unifi_pinned_cert,
                        port=self.unifi_port,
                        site=self.unifi_site,
                        protect_api=self.unifi_protect_api,
                        write_api=self.unifi_write_api,
                        access_host=self.unifi_access_host,
                        access_api_key=(
                            SecretStr(self.unifi_access_api_key)
                            if self.unifi_access_api_key
                            else None
                        ),
                        access_api_key_file=self.unifi_access_api_key_file,
                        access_port=self.unifi_access_port,
                        os_username=self.unifi_os_username,
                        os_password=(
                            SecretStr(self.unifi_os_password) if self.unifi_os_password else None
                        ),
                        os_password_file=self.unifi_os_password_file,
                        **legacy_tls,
                    )
                ]
                logger.info("single-controller env detected, promoted to controllers=[default]")
            elif self.stub_mode:
                self.controllers = [
                    ControllerConfig(
                        name="default",
                        host="stub",
                        api_key=SecretStr("stub"),
                        port=self.unifi_port,
                        site=self.unifi_site,
                        protect_api=self.unifi_protect_api,
                        write_api=self.unifi_write_api,
                        access_host=self.unifi_access_host or "stub",
                        access_api_key=SecretStr(self.unifi_access_api_key or "stub"),
                        access_port=self.unifi_access_port,
                        **legacy_tls,
                    )
                ]
            else:
                raise ValueError(self._missing_controller_message())

        if not self.stub_mode:
            set_aside_unsendable_keys(self.controllers)

        # Uniqueness check (applies to all sources, including caller-provided lists).
        names = [c.name for c in self.controllers]
        duplicates = sorted({n for n in names if names.count(n) > 1})
        if duplicates:
            raise ValueError(f"Duplicate controller names: {duplicates}")

        if self.default_controller and self.default_controller not in names:
            raise ValueError(
                f"MCP_UNIFI_DEFAULT_CONTROLLER names '{self.default_controller}', which is "
                f"not a configured controller. Configured: {sorted(names)}"
            )

        # Real mode requires at least one controller. (Stub mode always
        # synthesizes a default above, so this only fires if a caller passed
        # an explicit empty list with stub_mode=False.)
        if not self.stub_mode and not self.controllers:
            raise ValueError("Real mode requires at least one controller.")

        return self

    def _missing_controller_message(self) -> str:
        """Name the half of the single-controller config that is missing."""
        lead = "Real mode requires controller config."
        if self.unifi_host:
            return (
                f"{lead} UNIFI_HOST is set but there is no API key. Set UNIFI_API_KEY (or "
                f"UNIFI_API_KEY_FILE). Create the key under {_CREATE_KEY}."
            )
        if self.unifi_api_key.strip() or self.unifi_api_key_file is not None:
            return (
                f"{lead} An API key is set but UNIFI_HOST is not. Set UNIFI_HOST to the "
                f"gateway's address, for example 192.168.1.1."
            )
        return (
            f"{lead} Set either MCP_UNIFI_CONTROLLERS_FILE (YAML) or the legacy "
            "UNIFI_HOST + UNIFI_API_KEY (or UNIFI_API_KEY_FILE) env vars. "
            "Set STUB_MODE=true to run with mock data instead."
        )

    @property
    def stub_mode_hides_gateway(self) -> bool:
        """True when a real gateway is configured but stub mode answers every call.

        ``STUB_MODE`` defaults to true, and the controller config is built from
        ``UNIFI_HOST`` plus a key, or from a controllers file, whatever the
        mode. So someone who configures their gateway and never sets
        ``STUB_MODE=false`` gets the simulator's made-up devices, which look
        real. This is that state. The default is not changed here: flipping
        it is a breaking change. What changes is that the state is announced
        (:func:`log_stub_mode_warning`, and a line on every tool result).
        """
        return self.stub_mode and self._gateway_config_source is not None

    @property
    def gateway_config_source(self) -> str | None:
        """The setting that supplied real controller config, or ``None``. Never a value."""
        return self._gateway_config_source

    def safe_repr(self) -> dict[str, object]:
        """Return a redacted dict suitable for logging at startup.

        Crucially: ``api_key`` values are NEVER included. Each controller
        gets a ``key_set`` boolean instead. The boolean's name must not look
        like a secret's: ``api_key_set`` was redacted, so the answer was lost.
        """
        return {
            "stub_mode": self.stub_mode,
            "readonly": self.readonly,
            "approval": self.approval,
            "compact_responses": self.compact_responses,
            "force_full_text_responses": self.force_full_text_responses,
            "controllers_file": _path_or_none(self.controllers_file),
            "policy_file": _path_or_none(self.policy_file),
            "default_controller": self.default_controller or None,
            "controllers": [
                {
                    "name": c.name,
                    "host": c.host,
                    "port": c.port,
                    "site": c.site,
                    "verify_ssl": c.verify_ssl,
                    "pinned_cert": _path_or_none(c.pinned_cert),
                    "pinned_cert_sha256": c.pinned_cert_sha256,
                    "protect_api": c.protect_api,
                    "write_api": c.write_api,
                    "key_set": bool(c.api_key.get_secret_value()),
                    "api_key_file": _path_or_none(c.api_key_file),
                    "os_username_set": bool(c.os_username),
                    "os_pass_set": bool(c.os_password and c.os_password.get_secret_value()),
                    "os_password_file": _path_or_none(c.os_password_file),
                    "access_host": c.access_host,
                    "access_port": c.access_port,
                    "access_key_set": bool(
                        c.access_api_key and c.access_api_key.get_secret_value()
                    ),
                    "access_api_key_file": _path_or_none(c.access_api_key_file),
                }
                for c in self.controllers
            ],
            "iot_subnet_template": self.iot_subnet_template,
            "iot_dhcp_start_offset": self.iot_dhcp_start_offset,
            "iot_dhcp_stop_offset": self.iot_dhcp_stop_offset,
            "mcp_transport": self.mcp_transport,
            "mcp_host": self.mcp_host,
            "mcp_port": self.mcp_port,
            "log_level": self.log_level,
            "log_format": self.log_format,
            "auth_required": self.auth_required,
            "auth_token_file": _path_or_none(self.auth_token_file),
            "auth_client_ids": sorted(meta["client_id"] for meta in self.auth_token_map.values()),
        }


#: Completes "controller 'x' <key> ...".
_UNSENDABLE = (
    "contains a line break or a character that is not plain ASCII, so it cannot be sent. "
    "Copy the key again, on one line."
)
_BLANK = f"is blank. Create a key under {_CREATE_KEY}."


def set_aside_unsendable_keys(controllers: list[ControllerConfig]) -> None:
    """Keep an API key that cannot be an HTTP header away from the clients.

    Such a key, or a blank one, never worked. A line break inside one was worse than useless:
    the HTTP library's error quoted the whole key, and that text became the
    tool result the model reads. The message names the setting, never the key.

    Startup goes on, because the other controllers, and this one's console
    tools, work without the key. :func:`config_mistakes` reports it, and the
    registry refuses calls that need it.
    """
    for c in controllers:
        key = c.api_key.get_secret_value()
        if not key or _NOT_HEADER_SAFE.search(key):
            c.api_key = SecretStr("")
            c._keys_set_aside["api_key"] = _UNSENDABLE if key else _BLANK
        if c.access_api_key and _NOT_HEADER_SAFE.search(c.access_api_key.get_secret_value()):
            c.access_api_key = None
            c._keys_set_aside["access_api_key"] = _UNSENDABLE


#: Settings read straight from the environment, outside the :class:`Settings` model.
_ENV_ONLY_NAMES: frozenset[str] = frozenset(
    {
        "MCP_UNIFI_MODULES_ENABLED",
        "MCP_UNIFI_AUDIT_SINK",
        "MCP_UNIFI_AUDIT_PATH",
        "MCP_UNIFI_AUDIT_SYSLOG_ADDRESS",
        "MCP_UNIFI_OTEL_ENABLED",
        "MCP_UNIFI_OTEL_SERVICE_NAME",
    }
)


def known_env_names() -> set[str]:
    """Every environment variable name the server reads."""
    names = set(_ENV_ONLY_NAMES)
    for field_name, field_info in Settings.model_fields.items():
        alias = field_info.validation_alias
        if isinstance(alias, AliasChoices):
            names |= {choice.upper() for choice in alias.choices if isinstance(choice, str)}
        else:
            names.add(field_name.upper())
    return names


def _misspelled_env_names(present: set[str]) -> list[tuple[str, str]]:
    """``(name set, name probably meant)`` for near misses of a setting's name.

    Only near misses. The prefix is not ours alone: Kubernetes injects
    ``MCP_UNIFI_SERVICE_HOST`` and friends for a Service of that name.
    """
    known = known_env_names()
    # Not UNIFI_OS_*: other tools use UNIFI_USERNAME and UNIFI_PASSWORD, and this
    # must not steer anyone into supplying a console login they do not need.
    targets = sorted(
        n for n in known if n.startswith((_PREFIX, "UNIFI_")) and not n.startswith("UNIFI_OS_")
    )
    pairs: list[tuple[str, str]] = []
    for name in sorted(present - known):
        # The pattern: ``UNIFI_API_KEY:<key>`` on one .env line reads as a name.
        if name.startswith((_PREFIX, "UNIFI_")) and re.fullmatch(r"[A-Z0-9_]+", name):
            close = difflib.get_close_matches(name, targets, n=1, cutoff=0.88)
            if close and close[0] not in present:
                pairs.append((name, close[0]))
    return pairs


def _present_env_names(env: Mapping[str, str] | None, env_file: str | Path | None) -> set[str]:
    """Upper-cased names set in the environment or in the ``.env`` file Settings reads."""
    present = {key.upper() for key in (os.environ if env is None else env)}
    dotenv_path = Path(env_file if env_file is not None else str(Settings.model_config["env_file"]))
    if dotenv_path.is_file():
        present |= {key.upper() for key in dotenv_values(dotenv_path)}
    return present


def _unknown_field_message(field: str) -> str:
    """Explain a controllers-file name that is no setting.

    ``access_api_key:<key>`` with no space after the colon reads as one long
    name, so a name is quoted only when it is a setting or a near miss of one.
    """
    name, colon, _ = field.partition(":")
    if colon and name in ControllerConfig.model_fields:
        return f"'{name}' needs a space after its colon, so it is ignored."
    if re.fullmatch(r"[A-Za-z0-9_]+", field):
        close = difflib.get_close_matches(field.lower(), ControllerConfig.model_fields, n=1)
        if close:
            return f"'{field}' is not a setting and is ignored. Did you mean {close[0]}?"
    return (
        "one name is not a setting and is ignored. It is not shown here, because a value in "
        "the wrong place looks the same."
    )


def config_mistakes(
    settings: Settings,
    env: Mapping[str, str] | None = None,
    env_file: str | Path | None = None,
) -> list[str]:
    """Settings that load but cannot mean what they say, one sentence each.

    None of these is refused, because a server can be running with one today
    (one bad entry among several controllers, say). Each used to surface
    only as a confusing failure on a tool call, or, for a misspelled
    ``MCP_UNIFI_READONLY`` or ``pinned_cert``, not at all. No value is quoted.
    """
    found = [
        f"{name} is set, but it is not a setting and is ignored. Did you mean {meant}?"
        for name, meant in _misspelled_env_names(_present_env_names(env, env_file))
    ]
    for c in settings.controllers:
        found.extend(
            f"controller '{c.name}' in the controllers file: {_unknown_field_message(field)}"
            for field in c._unknown_fields
        )
    if settings.stub_mode:
        return found
    for c in settings.controllers:
        hosts = [("host (UNIFI_HOST)", c.host)]
        if c.access_host:
            hosts.append(("access_host (UNIFI_ACCESS_HOST)", c.access_host))
        for label, host in hosts:
            problem = host_problem(host)
            if problem:
                found.append(f"controller '{c.name}': {label} {problem}.")
        if c.api_key_problem:
            found.append(
                f"{c.api_key_problem} Network and Protect calls to this controller fail until then."
            )
        if "access_api_key" in c._keys_set_aside:
            found.append(
                f"controller '{c.name}' access_api_key (UNIFI_ACCESS_API_KEY) {_UNSENDABLE} "
                f"Access is off for this controller until then."
            )
    modules = (os.environ if env is None else env).get("MCP_UNIFI_MODULES_ENABLED", "")
    if "access" in {part.strip() for part in modules.split(",")} and not any(
        c.access_host and (c.access_api_key or "access_api_key" in c._keys_set_aside)
        for c in settings.controllers
    ):
        found.append(
            "The access module is enabled but no controller has an Access hub, so every Access "
            "tool will fail. Set UNIFI_ACCESS_HOST and UNIFI_ACCESS_API_KEY, or remove access "
            "from MCP_UNIFI_MODULES_ENABLED."
        )
    return found


def log_config_mistakes(settings: Settings) -> None:
    """Log every :func:`config_mistakes` line once at startup."""
    for line in config_mistakes(settings):
        logger.warning("%s", line)


def log_legacy_shape_warnings(settings: Settings) -> None:
    """Warn once per boot for every controller still on the legacy shape.

    The legacy shape is an API key supplied as a value (environment variable
    or inline YAML) rather than ``api_key_file``, or ``verify_ssl`` off. Both
    keep working. This is the one-time startup warning ADR 0003 names as its
    unbuilt interim step, and step 1 of ADR 0007's reversal path: opt-in,
    then warn on every boot for a release, then flip at a major. Without the
    warning the path is a promise; with it, the schedule is running.

    Silent in stub mode, which talks to no gateway. One line per controller,
    naming it, plus one line when HTTP bearer tokens come from the
    environment.
    """
    if settings.stub_mode:
        return
    for c in settings.controllers:
        legacy: list[str] = []
        if c.api_key_file is None:
            legacy.append("API key supplied as a value (file-backed form: api_key_file)")
        if not c.verify_ssl:
            legacy.append(
                "TLS verification off (pin the console certificate with "
                f"{tls.PIN_COMMAND} and set pinned_cert, or set verify_ssl: true)"
            )
        if legacy:
            logger.warning(
                "controller '%s' runs the legacy configuration shape: %s. Supported "
                "through 0.x; it becomes mandatory only at a major release. See %s.",
                c.name,
                "; ".join(legacy),
                ADR_0007,
            )
    if settings.mcp_transport != "stdio" and settings.auth_tokens.strip():
        logger.warning(
            "HTTP bearer tokens supplied via MCP_UNIFI_AUTH_TOKENS (a value) is the legacy "
            "configuration shape; MCP_UNIFI_AUTH_TOKEN_FILE is the file-backed form. "
            "Supported through 0.x; it becomes mandatory only at a major release. See %s.",
            ADR_0007,
        )


#: The line appended to every tool result while :attr:`Settings.stub_mode_hides_gateway`
#: holds. Plain words, because the model relays it to a person who may not
#: know what stub mode is. Every result carries it, not only the first: a
#: conversation can start anywhere, and the data never stops being made up.
SIMULATED_DATA_NOTICE = (
    "NOTE: this answer is simulated sample data, not your network. A UniFi "
    "gateway is configured, but stub mode is on (STUB_MODE defaults to true), "
    "so mcp-unifi answered from its built-in simulator and did not contact the "
    "gateway. Set STUB_MODE=false to read your own network."
)


def log_stub_mode_warning(settings: Settings) -> bool:
    """Warn once per boot when a configured gateway is being ignored for stub data.

    Covers both ways into the state: ``STUB_MODE`` unset (it defaults to
    true), and ``STUB_MODE=true`` set alongside a gateway, which is what the
    Claude Desktop form sends while its Stub Mode box is still ticked. The
    message says which it saw and names the setting that supplied the
    gateway, never a value from it. Returns whether it warned.
    """
    if not settings.stub_mode_hides_gateway:
        return False
    how = (
        "STUB_MODE is true"
        if "stub_mode" in settings.model_fields_set
        else "STUB_MODE is unset, and it defaults to true"
    )
    logger.warning(
        "SIMULATED DATA: a UniFi gateway is configured (%s) but %s, so every tool "
        "answers from the built-in simulator with made-up devices and the gateway is "
        "never contacted. Set STUB_MODE=false to use your own network. Each tool "
        "result says this too.",
        settings.gateway_config_source,
        how,
    )
    return True


#: Bare names that are documented and stay supported, so they get no warning.
#: ``FORCE_FULL_TEXT_RESPONSES`` is the name 0.19.0 shipped.
_DOCUMENTED_BARE_NAMES: frozenset[str] = frozenset({"FORCE_FULL_TEXT_RESPONSES"})

_PREFIX = "MCP_UNIFI_"


def _bare_name_aliases() -> list[tuple[str, str]]:
    """``(prefixed, bare)`` variable names for every setting with an undocumented bare name.

    A field declared ``AliasChoices("MCP_UNIFI_X", "x")`` lists the field name
    as its second choice so ``Settings(x=...)`` keeps working. Environment
    matching is case-insensitive, so that choice also binds the bare variable
    ``X``. Derived from the model rather than listed, so a setting added the
    same way later is covered without anyone remembering to add it here.
    """
    pairs: list[tuple[str, str]] = []
    for field_info in Settings.model_fields.values():
        alias = field_info.validation_alias
        if not isinstance(alias, AliasChoices):
            continue
        names = [choice.upper() for choice in alias.choices if isinstance(choice, str)]
        prefixed = next((n for n in names if n.startswith(_PREFIX)), None)
        if prefixed is None or any(n in _DOCUMENTED_BARE_NAMES for n in names):
            continue
        pairs.extend((prefixed, n) for n in names if not n.startswith(_PREFIX))
    return pairs


def log_bare_name_warnings(
    env: Mapping[str, str] | None = None,
    env_file: str | Path | None = None,
) -> list[str]:
    """Warn once per setting that was supplied only through its bare name.

    ``READONLY``, ``AUTH_REQUIRED``, ``CLIENT_ID`` and the rest are read as
    ``MCP_UNIFI_READONLY`` and so on (see :func:`_bare_name_aliases`), and are
    documented nowhere. A stray ``CLIENT_ID`` left by unrelated tooling aborts
    boot, and a stray ``AUTH_REQUIRED=false`` turns authentication off.
    They are still read in this release, because dropping one silently could
    fail open (a deployment relying on ``READONLY=true`` would start
    writing). Each warning names the variable to use instead and never the
    value.

    Looks at the process environment and at the ``.env`` file Settings reads,
    since either can supply a bare name. Returns the bare names warned about.
    """
    present = _present_env_names(env, env_file)
    warned: list[str] = []
    for prefixed, bare in _bare_name_aliases():
        if bare in present and prefixed not in present:
            logger.warning(
                "%s is set and is being read as %s. The bare name is undocumented and "
                "will stop being read in a later release; set %s instead.",
                bare,
                prefixed,
                prefixed,
            )
            warned.append(bare)
    return warned


def _load_controllers_from_yaml(path: Path) -> list[ControllerConfig]:
    """Parse a YAML file into a list of ControllerConfig.

    Expected shape (top-level list, OR a dict with a 'controllers' key):

        - name: home
          host: 192.168.1.1
          api_key: abc123
          port: 443
          site: default
          verify_ssl: false
        - name: office
          host: 10.0.0.1
          api_key: def456
        - name: datacenter
          host: unifi.example.com
          api_key_file: /run/secrets/unifi_api_key   # verify_ssl defaults to true here
        - name: home
          host: 192.168.1.1
          api_key: ghi789
          pinned_cert: /etc/mcp-unifi/pins/home.pem  # from mcp-unifi-pin-cert

    Raises ValueError if the file can't be read or parsed.
    """
    _configured_path(path, "MCP_UNIFI_CONTROLLERS_FILE")
    if not path.exists():
        raise ValueError(f"controllers_file does not exist: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        # PyYAML's message quotes the offending line of the file, which in a
        # controllers file is as likely as not the line holding an api_key.
        # Keep the position, drop the quote, and drop the cause so the
        # traceback cannot print it either.
        mark = getattr(exc, "problem_mark", None)
        where = (
            f" at line {mark.line + 1}, column {mark.column + 1}"
            if mark is not None and hasattr(mark, "line")
            else ""
        )
        raise ValueError(
            f"controllers_file is not valid YAML ({path}){where}. The parser's message is "
            f"withheld because it quotes the file; open it at that position."
        ) from None

    if isinstance(raw, dict) and "controllers" in raw:
        items: Any = raw["controllers"]
    else:
        items = raw

    if not isinstance(items, list):
        raise ValueError(
            f"controllers_file must contain a list (or a dict with 'controllers:' key): {path}"
        )

    return [_controller_from_entry(number, item) for number, item in enumerate(items, start=1)]


def _controller_from_entry(number: int, item: Any) -> ControllerConfig:
    """Build one controller, naming its entry when it is wrong and never its values."""
    if not isinstance(item, dict):
        raise ValueError(
            f"controllers_file entry {number} is not a set of 'name: value' lines. Each entry "
            f"needs name, host, and api_key or api_key_file."
        )
    try:
        controller = ControllerConfig(**{str(key): value for key, value in item.items()})
    except ValidationError as exc:
        where = f"controllers_file entry {number} ('{item.get('name', 'no name')}')"
        raise ValueError(f"{where}: {'; '.join(_error_texts(exc))}") from None
    controller._unknown_fields = tuple(
        sorted(str(key) for key in item if str(key) not in ControllerConfig.model_fields)
    )
    return controller


class ConfigurationError(ValueError):
    """Startup configuration is invalid.

    Its text names the field and the problem and never a configured value.
    Raised by :func:`load_settings` in place of pydantic's ``ValidationError``,
    whose message prints ``input_value=`` for the object being validated. For
    a model-level check on ``Settings`` that object is the whole environment
    (``UNIFI_API_KEY``, ``MCP_UNIFI_AUTH_TOKENS``, ``.env``), and for one on
    ``ControllerConfig`` it is the controller entry with the key already
    resolved from ``api_key_file``. Startup fails before logging is
    configured, so that text lands verbatim in stderr and the container log,
    where a healthcheck restart loop repeats it. Verified by test: a wrong
    ``MCP_UNIFI_DEFAULT_CONTROLLER`` printed a live bearer token.
    """


def describe_validation_error(exc: ValidationError) -> str:
    """Render a pydantic error as ``loc: msg`` lines, without any input value.

    ``include_input=False`` is the whole point; ``include_context=False`` also
    drops the ``ctx`` dict, which carries the raised exception object for a
    validator error. The ``msg`` text that remains is pydantic's own wording
    plus the messages this module writes, none of which quote a value.
    """
    texts = [f"  {text}" for text in _error_texts(exc)]
    return "\n".join([f"{exc.error_count()} configuration error(s):", *texts])


def _error_texts(exc: ValidationError) -> list[str]:
    """One line of text per error. A line break in a configured name is escaped."""
    return [
        escape_control(
            f"{'.'.join(str(part) for part in error.get('loc', ())) or 'settings'}: "
            f"{error.get('msg', 'invalid')}"
        )
        for error in exc.errors(include_url=False, include_context=False, include_input=False)
    ]


def load_settings() -> Settings:
    """Build a Settings instance from the environment.

    Raises :class:`ConfigurationError` on invalid configuration. ``from None``
    is deliberate: the original ``ValidationError`` carries the input values,
    and a chained cause is printed in full by the default traceback handler.
    """
    try:
        return Settings()
    except ValidationError as exc:
        raise ConfigurationError(describe_validation_error(exc)) from None

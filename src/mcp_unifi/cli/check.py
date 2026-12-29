"""Check that the configured UniFi gateway answers, before an MCP client needs it.

Usage::

    mcp-unifi-check                                       # same settings as the server
    docker exec mcp-unifi python -m mcp_unifi.cli.check   # inside a running container

``/health`` says the server process is up. It never contacts the gateway, so
a wrong API key looks healthy until the first tool call fails. This command
reads the same environment variables, ``.env`` and controllers file as the
server and asks each controller for its system information, through the
server's own clients. It sends ``GET`` requests only and changes nothing.

It prints one line per check, with the fix under each one that needs
attention. It never prints an API key.

Exit codes: ``0`` every check passed (a ``WARN`` line does not fail the run),
``1`` at least one check failed, or stub mode is on.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import re
import sys
from collections.abc import Awaitable, Iterable, Sequence

import httpx

from mcp_unifi import tls
from mcp_unifi.clients.errors import UniFiError
from mcp_unifi.config import (
    ConfigurationError,
    ControllerConfig,
    Settings,
    config_mistakes,
    escape_control,
    host_problem,
    load_settings,
    set_aside_unsendable_keys,
)
from mcp_unifi.dispatcher import (
    KNOWN_MODULES,
    ControllerRegistry,
    _enabled_modules,
    build_registry,
)

#: Oldest UniFi Network major version the documentation supports.
MIN_NETWORK_MAJOR = 9

_KEY_PLACE = "Settings, Control Plane, Integrations on the gateway"

_NOT_A_CONSOLE = (
    "check that UNIFI_HOST is the UniFi console itself and that it runs the Network application"
)


class _Report:
    """Prints the lines and remembers whether one failed.

    Some lines carry text from the gateway or from an HTTP library error.
    Every line is therefore cleaned here: configured secrets are masked, and
    control characters are escaped so that nothing can drive the terminal.
    """

    def __init__(self, controllers: Iterable[ControllerConfig] = ()) -> None:
        self.failed = False
        values = {
            secret.get_secret_value()
            for ctrl in controllers
            for secret in (ctrl.api_key, ctrl.access_api_key, ctrl.os_password)
            if secret is not None
        }
        # An error can quote a value raw or escaped. Shorter than 4 characters
        # is no real secret, and masking it would garble every word.
        forms = {form for value in values for form in (value, ascii(value)[1:-1])}
        self._secrets = sorted((f for f in forms if len(f) >= 4), key=len, reverse=True)

    def _clean(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "[REDACTED]")
        return escape_control(text)

    def line(self, status: str, check: str, detail: str, fix: str = "") -> None:
        self.failed = self.failed or status == "FAIL"
        print(self._clean(f"{status:<4}  {check}: {detail}"))
        if fix:
            print(self._clean(f"      fix: {fix}"))


def _tls_line(report: _Report, label: str, ctrl: ControllerConfig) -> None:
    if ctrl.pinned_cert is not None:
        report.line("OK", f"{label}TLS", "the gateway presented the pinned certificate")
    elif ctrl.verify_ssl:
        report.line("OK", f"{label}TLS", "the certificate was verified")
    else:
        report.line(
            "WARN",
            f"{label}TLS",
            "encrypted, but the certificate is not checked",
            f"record it with {tls.PIN_COMMAND} and set UNIFI_PINNED_CERT (pinned_cert)",
        )


def _unreachable(report: _Report, label: str, ctrl: ControllerConfig, exc: UniFiError) -> None:
    """Report a request that got no HTTP answer: TLS refused it, or nothing answered."""
    if tls.is_verification_failure(exc):
        report.line("OK", f"{label}reachable", f"port {ctrl.port} answers")
        report.line(
            "FAIL",
            f"{label}TLS",
            "the certificate does not match the pin"
            if ctrl.pinned_cert is not None
            else "the certificate is not trusted by this machine",
            f"compare the console's fingerprint, then record it with {tls.PIN_COMMAND} and set "
            "UNIFI_PINNED_CERT (pinned_cert)",
        )
        return
    report.line(
        "FAIL",
        f"{label}reachable",
        f"no answer on port {ctrl.port} ({exc})",
        "check UNIFI_HOST and UNIFI_PORT, and that this machine (or container) can reach the "
        "gateway's network",
    )


def _refused(report: _Report, label: str, ctrl: ControllerConfig, exc: UniFiError) -> None:
    """Report an HTTP answer that was not the system information."""
    if "NoSiteContext" in exc.detail:
        report.line(
            "FAIL",
            f"{label}site",
            f"the gateway does not offer the site '{ctrl.site}' to this key",
            "set UNIFI_SITE to the site's short name from the console URL (usually 'default')",
        )
    elif exc.status in (401, 403):
        report.line(
            "FAIL",
            f"{label}API key",
            f"the gateway refused it (HTTP {exc.status})",
            f"create a key under {_KEY_PLACE} and set UNIFI_API_KEY; a Site Manager "
            "(unifi.ui.com) key does not work here",
        )
    else:
        report.line(
            "FAIL",
            f"{label}Network application",
            f"unexpected answer ({exc})",
            _NOT_A_CONSOLE,
        )


def _version_line(report: _Report, label: str, version: str) -> None:
    if int(version.split(".")[0]) < MIN_NETWORK_MAJOR:
        report.line(
            "WARN",
            f"{label}Network version",
            f"{version} is older than {MIN_NETWORK_MAJOR}.x, the oldest supported version",
            "update the UniFi Network application; some tools will fail until then",
        )
    else:
        report.line("OK", f"{label}Network version", version)


async def _module_line(report: _Report, check: str, request: Awaitable[object], fix: str) -> None:
    try:
        await request
    except UniFiError as exc:
        report.line("FAIL", check, str(exc), fix)
    else:
        report.line("OK", check, "answers")


async def _check_controller(
    report: _Report,
    registry: ControllerRegistry,
    ctrl: ControllerConfig,
    label: str,
    modules: Sequence[str],
) -> None:
    if ctrl.api_key_problem:
        report.line("FAIL", f"{label}API key", "not tried, because it cannot be sent")
        return
    if host_problem(ctrl.host):
        # config_mistakes has already said what is wrong and how to write it.
        report.line("FAIL", f"{label}reachable", "not tried, because the host is not an address")
        return
    try:
        info = await registry.get(ctrl.name).get_system_info()
    except httpx.InvalidURL:
        report.line(
            "FAIL",
            f"{label}reachable",
            "not tried, because the settings do not make a valid URL",
            "check UNIFI_HOST, UNIFI_PORT and UNIFI_SITE",
        )
        return
    except UniFiError as exc:
        if exc.status is None:
            _unreachable(report, label, ctrl, exc)
            return
        report.line("OK", f"{label}reachable", f"port {ctrl.port} answers")
        _tls_line(report, label, ctrl)
        _refused(report, label, ctrl, exc)
        return
    report.line("OK", f"{label}reachable", f"port {ctrl.port} answers")
    _tls_line(report, label, ctrl)
    version = info.get("version")
    # Every console reports a version here, so an answer without one came from
    # something else. The pattern also keeps gateway text off the terminal.
    if not isinstance(version, str) or not re.fullmatch(r"\d{1,4}(\.[\w-]{1,20}){0,5}", version):
        report.line(
            "FAIL",
            f"{label}Network application",
            "the answer is not UniFi system information",
            _NOT_A_CONSOLE,
        )
        return
    report.line("OK", f"{label}API key", f"accepted for site '{ctrl.site}'")
    _version_line(report, label, version)

    if "protect" in modules:
        await _module_line(
            report,
            f"{label}Protect",
            registry.get_protect(ctrl.name).list_cameras(),
            "check that Protect runs on this console; on UniFi OS 5 try "
            "UNIFI_PROTECT_API=integration",
        )
    if (
        "access" in modules
        and ctrl.access_host
        and ctrl.access_api_key
        and not host_problem(ctrl.access_host)
    ):
        await _module_line(
            report,
            f"{label}Access",
            registry.get_access(ctrl.name).get_system_info(),
            "check UNIFI_ACCESS_HOST, UNIFI_ACCESS_PORT and UNIFI_ACCESS_API_KEY; the Access key "
            "is separate from the Network key",
        )


async def _check(settings: Settings) -> bool:
    """Run every check, print the lines, and return whether all of them passed."""
    report = _Report(settings.controllers)
    if settings.stub_mode:
        report.line(
            "FAIL",
            "stub mode",
            "on, so the server answers with made-up data and never contacts a gateway",
            "set STUB_MODE=false",
        )
        if not settings.stub_mode_hides_gateway:
            report.line("FAIL", "gateway", "none configured", "set UNIFI_HOST and UNIFI_API_KEY")
            return False
        # Go on and check the gateway that is configured, so one run finds everything.
        settings = settings.model_copy(update={"stub_mode": False})
        # Loading skips this in stub mode, where no key is ever sent.
        set_aside_unsendable_keys(settings.controllers)
    for mistake in config_mistakes(settings):
        report.line("WARN", "settings", mistake)
    if settings.readonly:
        report.line("OK", "read-only", "on, so no tool can change the network")
    else:
        report.line(
            "WARN",
            "read-only",
            "off, so tools can change the network",
            "set MCP_UNIFI_READONLY=true until you want changes made",
        )
    modules = _enabled_modules()
    unknown = sorted(set(modules) - KNOWN_MODULES)
    if unknown:
        report.line(
            "FAIL",
            "modules",
            f"{len(unknown)} unknown name(s) in MCP_UNIFI_MODULES_ENABLED",
            f"use a comma-separated list of {', '.join(sorted(KNOWN_MODULES))}",
        )

    registry = build_registry(settings)
    several = len(settings.controllers) > 1
    for ctrl in settings.controllers:
        label = f"[{ctrl.name}] " if several else ""
        await _check_controller(report, registry, ctrl, label, modules)
    return not report.failed


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-unifi-check",
        description=(
            "Check that the configured UniFi gateway can be reached, that its TLS certificate "
            "and the API key are accepted, and which Network version it runs. Reads the same "
            "settings as the server. Read-only: it sends GET requests and changes nothing."
        ),
        epilog="Exit code 0 when every check passed, 1 when one failed or stub mode is on.",
    )
    parser.parse_args(argv)
    try:
        settings = load_settings()
    except ConfigurationError as exc:
        # The message is one line per mistake, and values in it are already escaped.
        first, *more = str(exc).split("\n")
        _Report().line("FAIL", "settings", first)
        for line in more:
            print(f"    {escape_control(line)}")
        return 1
    # The clients log each retry. The lines below already say what failed.
    client_logger = logging.getLogger("mcp_unifi")
    level = client_logger.level
    client_logger.setLevel(logging.CRITICAL)
    try:
        ok = asyncio.run(_check(settings))
    finally:
        client_logger.setLevel(level)
    print("\nAll checks passed." if ok else "\nNot ready. Fix the FAIL lines above and run again.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

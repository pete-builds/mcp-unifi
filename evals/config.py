"""What the operator configured: which model to grade, and how much it may spend.

Standard library only, so the workflow's preflight job can run
``python3 -m evals.config`` before anything is installed.

Three answers are possible, and they are never mixed up:

``ready``          one provider is fully configured
``unconfigured``   nothing is set. Normal for a fork; nothing is graded
``misconfigured``  some settings are present and the rest are missing or
                   invalid. Always a mistake, so it is an error, not a skip

A key never leaves this module except inside a request header. It is kept out
of ``repr``, and :meth:`ModelTarget.scrub` removes it from everything a
provider sends back before any other code sees the text.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from typing import Any
from urllib.parse import quote, urlsplit

from evals import report

ENV_BASE_URL = "MCP_UNIFI_EVAL_BASE_URL"
ENV_API_KEY = "MCP_UNIFI_EVAL_API_KEY"
ENV_MODEL = "MCP_UNIFI_EVAL_MODEL"
ENV_ANTHROPIC_KEY = "ANTHROPIC_API_KEY"

ANTHROPIC_BASE_URL = "https://api.anthropic.com"

READY = "ready"
UNCONFIGURED = "unconfigured"
MISCONFIGURED = "misconfigured"

#: A shorter "key" is a placeholder for a gateway that needs none. Replacing
#: every "x" in a response would corrupt it and protect nothing.
MIN_SECRET_CHARS = 8


class ConfigError(ValueError):
    """A setting is present but unusable. The message never quotes a secret."""


@dataclass(frozen=True, slots=True)
class ModelTarget:
    """Where to send a request, and what to call it in a report."""

    provider: str
    model: str
    base_url: str = field(repr=False)
    _api_key: str = field(repr=False)

    @property
    def label(self) -> str:
        """Safe-to-print identifier: provider and model id, never the key."""
        return f"{self.provider}:{self.model}"

    def scrub(self, value: Any) -> Any:
        """Return ``value`` with the key and any URL password replaced.

        Some gateways echo part of the request in an error body. This runs on
        the whole body before it is cut to length, so half a key cannot
        survive at the edge.
        """
        if isinstance(value, str):
            for secret in self._secrets():
                value = value.replace(secret, "[REDACTED]")
            return value
        if isinstance(value, list):
            return [self.scrub(item) for item in value]
        if isinstance(value, dict):
            return {self.scrub(key): self.scrub(item) for key, item in value.items()}
        return value

    def _secrets(self) -> list[str]:
        try:
            password = urlsplit(self.base_url).password or ""
        except ValueError:
            password = ""
        found = {s for raw in (self._api_key, password) for s in (raw, quote(raw, safe=""))}
        return sorted((s for s in found if len(s) >= MIN_SECRET_CHARS), key=len, reverse=True)


@dataclass(frozen=True, slots=True)
class Limits:
    """Hard caps on one run. Each has an environment variable and a cheap default."""

    #: Cases per class (per tier for tool_selection). The rest are ``not_run``.
    max_cases: int = 50
    #: Model turns in one multi-step case.
    max_turns: int = 8
    #: HTTP requests in the whole run, retries included.
    max_requests: int = 300
    #: Output cap per request. Current models think before they answer and
    #: that counts here, so a much lower cap cuts answers off.
    max_output_tokens: int = 2048
    #: Input plus output tokens in the whole run.
    token_budget: int = 1_500_000

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Limits:
        source = os.environ if env is None else env
        values: dict[str, int] = {}
        for spec in fields(cls):
            name = f"MCP_UNIFI_EVAL_{spec.name.upper()}"
            raw = source.get(name, "").strip()
            if not raw:
                continue
            if not raw.isdecimal() or int(raw) < 1:
                raise ConfigError(f"{name} must be a whole number of 1 or more")
            values[spec.name] = int(raw)
        return cls(**values)


def discover_target(
    model_override: str | None = None, env: Mapping[str, str] | None = None
) -> tuple[str, ModelTarget | None, str]:
    """Return ``(status, target, reason)``. ``target`` is set only when ready."""
    source = os.environ if env is None else env
    model = (model_override or source.get(ENV_MODEL, "")).strip()
    base_url = source.get(ENV_BASE_URL, "").strip().rstrip("/")
    api_key = source.get(ENV_API_KEY, "").strip()
    anthropic_key = source.get(ENV_ANTHROPIC_KEY, "").strip()

    if not (model or base_url or api_key or anthropic_key):
        return (
            UNCONFIGURED,
            None,
            f"no model configured: set {ENV_BASE_URL} + {ENV_API_KEY} + {ENV_MODEL}, "
            f"or {ENV_ANTHROPIC_KEY} + {ENV_MODEL}",
        )
    if base_url or api_key:
        wanted = {ENV_BASE_URL: base_url, ENV_API_KEY: api_key, ENV_MODEL: model}
    else:
        wanted = {ENV_ANTHROPIC_KEY: anthropic_key, ENV_MODEL: model}
    missing = [name for name, value in wanted.items() if not value]
    if missing:
        present = [name for name, value in wanted.items() if value]
        return (
            MISCONFIGURED,
            None,
            f"{' and '.join(present)} set, but {' and '.join(missing)} missing; "
            "set all of them or none",
        )
    if base_url:
        if not base_url.startswith(("http://", "https://")):
            return MISCONFIGURED, None, f"{ENV_BASE_URL} must start with http:// or https://"
        target = ModelTarget("openai-compatible", model, base_url, api_key)
        return READY, target, f"using OpenAI-compatible endpoint for {model}"
    target = ModelTarget("anthropic", model, ANTHROPIC_BASE_URL, anthropic_key)
    return READY, target, f"using the Anthropic Messages API for {model}"


def preflight() -> int:
    """Tell the workflow whether there is anything to grade. Sends no request."""
    status, _, reason = discover_target()
    try:
        Limits.from_env()
    except ConfigError as exc:
        status, reason = MISCONFIGURED, str(exc)
    print(f"{status}: {reason}")
    report.write_github_output("configured", "true" if status == READY else "false")
    if status == MISCONFIGURED:
        report.annotate("error", "Agent evals are half configured", reason)
        report.append_summary(f"## Agent evals: MISCONFIGURED\n\nNothing was graded. {reason}.\n")
        return 2
    if status == UNCONFIGURED:
        report.annotate("notice", "Agent evals are not configured", f"Nothing was graded: {reason}")
        report.append_summary(
            "## Agent evals: UNCONFIGURED\n\n"
            "**No model was graded.** The green check on this run means only that the "
            f"configuration was read.\n\n{reason}.\n\nIn the repository settings the Anthropic "
            "key is the secret `MCP_UNIFI_EVAL_ANTHROPIC_KEY`. See `evals/README.md`.\n"
        )
    return 0


__all__ = [
    "MISCONFIGURED",
    "READY",
    "UNCONFIGURED",
    "ConfigError",
    "Limits",
    "ModelTarget",
    "discover_target",
    "preflight",
]


if __name__ == "__main__":
    raise SystemExit(preflight())

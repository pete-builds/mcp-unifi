"""Load a console recording and serve it to the real client.

The recordings live in ``tests/fixtures/consoles/``. ``python
scripts/probe_integration_api.py --capture`` makes them, and
``docs/compatibility-testing.md`` describes the format.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "consoles"
FORMAT = "mcp-unifi-capture"
#: Format versions this loader reads. Add a number here, never reuse one.
VERSIONS = frozenset({1})


class FixtureError(ValueError):
    """The file is not a recording this loader can read."""


@dataclass(frozen=True)
class ConsoleFixture:
    name: str
    synthetic: bool
    console: str
    network_version: str | None
    allowed: frozenset[str]
    responses: dict[str, dict[str, Any]]

    def handler(self, site: str = "default") -> Callable[[httpx.Request], httpx.Response]:
        """A respx or ``MockTransport`` handler. A route not recorded is a 404."""
        by_path = {
            "/proxy/network" + path.replace("{site}", site): entry
            for path, entry in self.responses.items()
        }

        def handle(request: httpx.Request) -> httpx.Response:
            entry = by_path.get(request.url.path)
            if request.method != "GET" or entry is None:
                return httpx.Response(404, json={"meta": {"rc": "error"}, "data": []})
            return httpx.Response(entry["status"], json=entry["body"])

        return handle


def load(path: Path) -> ConsoleFixture:
    """Read ``path``, or raise :class:`FixtureError` saying what is wrong with it."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise FixtureError(f"{path.name}: not JSON: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("format") != FORMAT:
        raise FixtureError(f"{path.name}: not a {FORMAT} file")
    if raw.get("format_version") not in VERSIONS:
        raise FixtureError(
            f"{path.name}: format_version {raw.get('format_version')!r}; "
            f"this loader reads {sorted(VERSIONS)}"
        )
    try:
        return ConsoleFixture(
            name=path.stem,
            synthetic=raw["synthetic"],
            console=raw["console"],
            network_version=raw["network_version"],
            allowed=frozenset(raw["allowed"]),
            responses={r["path"]: r for r in raw["responses"]},
        )
    except (KeyError, TypeError) as exc:
        raise FixtureError(f"{path.name}: missing or malformed {exc}") from exc


def all_fixtures() -> list[Path]:
    return sorted(FIXTURE_DIR.glob("*.json"))

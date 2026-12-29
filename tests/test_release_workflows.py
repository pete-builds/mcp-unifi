"""What the release workflows install, they pin.

These jobs hold the identity that signs the image and publishes to the MCP
Registry, and they run only on a release tag, so nothing else would notice a
download that went back to "whatever is newest".
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"


def _scripts(workflow: str) -> dict[str, dict[str, Any]]:
    """Every step of ``workflow`` that runs a script, by name."""
    data = yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))
    return {
        step["name"]: step
        for job in data["jobs"].values()
        for step in job["steps"]
        if "run" in step
    }


def test_the_desktop_bundle_is_built_from_the_hash_locked_requirements() -> None:
    script = _scripts("release.yml")["Build .dxt bundle"]["run"]
    installs = [line.strip() for line in script.splitlines() if "pip install" in line]
    assert installs == [
        "pip install --require-hashes --target dist/dxt/bundle -r requirements.lock",
        "pip install --no-deps --target dist/dxt/bundle .",
    ]


def test_mcp_publisher_is_checked_against_a_pinned_hash_before_it_is_unpacked() -> None:
    step = _scripts("publish-mcp.yml")["Install mcp-publisher"]
    script = step["run"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", step["env"]["PUBLISHER_VERSION"])
    assert re.fullmatch(r"[0-9a-f]{64}", step["env"]["PUBLISHER_SHA256"])
    assert "set -euo pipefail" in script
    assert "releases/latest" not in script
    download, check, unpack = (script.index(s) for s in ("curl ", "sha256sum --check", "tar x"))
    assert download < check < unpack

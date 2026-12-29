"""The experimental ``.mcpb`` manifest is the shipped form with a different launcher.

CI starts the built bundle on three operating systems
(``.github/workflows/mcpb-experimental.yml``). These pin what that run
assumes, without needing ``uv``.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def bundle() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "mcpb_bundle", REPO_ROOT / "scripts" / "mcpb_bundle.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_only_the_launcher_differs_from_the_shipped_manifest(bundle: ModuleType) -> None:
    shipped = json.loads((REPO_ROOT / "manifest.json").read_text(encoding="utf-8"))
    built = bundle.bundle_manifest()
    changed = {key for key in shipped.keys() | built.keys() if shipped.get(key) != built.get(key)}
    assert changed == {"manifest_version", "server", "compatibility"}
    env = dict(shipped["server"]["mcp_config"]["env"])
    del env["PYTHONPATH"]
    assert built["server"]["mcp_config"]["env"] == env
    assert (REPO_ROOT / built["server"]["entry_point"]).is_file()


def test_the_form_defaults_start_read_only_on_sample_data(
    bundle: ModuleType, tmp_path: Path
) -> None:
    command, env = bundle.launch_command(bundle.bundle_manifest(), tmp_path / "b", tmp_path / "h")
    assert command[:4] == ["uv", "run", "--directory", str(tmp_path / "b")]
    assert env["STUB_MODE"] == "true"
    assert env["MCP_UNIFI_READONLY"] == "true"
    assert env["MCP_TRANSPORT"] == "stdio"
    # An absolute path: a desktop app can start the server in a folder it cannot write to.
    assert env["MCP_UNIFI_AUDIT_PATH"] == f"{tmp_path / 'h'}/.mcp-unifi/audit.jsonl"
    assert not any("${" in text for text in [*command, *env.values()])


def test_the_workflow_pins_every_action_by_commit() -> None:
    """A tag can be moved to other code; a full commit SHA cannot."""
    text = (REPO_ROOT / ".github/workflows/mcpb-experimental.yml").read_text(encoding="utf-8")
    uses = re.findall(r"uses:\s*(\S.*)", text)
    assert len(uses) >= 6, uses
    assert [u for u in uses if not re.fullmatch(r"[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)*", u)] == []

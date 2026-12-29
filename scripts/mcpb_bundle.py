"""Build and smoke-test the EXPERIMENTAL cross-platform Claude Desktop bundle (.mcpb).

Usage::

    python scripts/mcpb_bundle.py build mcp-unifi.mcpb     # needs uv, for the lock file
    python scripts/mcpb_bundle.py smoke mcp-unifi.mcpb     # needs uv; run on each platform

The released ``.dxt`` carries compiled packages for one platform and one
Python. This bundle carries the source, ``pyproject.toml`` and a ``uv.lock``
instead, and uses the ``uv`` server type of MCPB manifest 0.4: Claude Desktop
finds or downloads ``uv``, which fetches Python and the right packages for the
machine. The form comes from the repo's ``manifest.json``, so the two bundles
cannot drift apart.

``smoke`` does what Claude Desktop is documented to do with the manifest: fill
in the form's defaults, start the declared command, and speak MCP over stdio.
It proves the bundle starts on that operating system. It does NOT prove that
Claude Desktop installs it: no one here has tried that.

Standard library only, so the smoke test needs nothing installed but ``uv``.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ENTRY_POINT = "src/mcp_unifi/server.py"
FILES = ("pyproject.toml", "README.md", "LICENSE")

#: How long the first start may take. It downloads every package, and Python too
#: when uv finds none it may use (the CI smoke test makes sure it finds none).
START_TIMEOUT_SECONDS = 300


def bundle_manifest() -> dict[str, Any]:
    """The repo's ``manifest.json``, changed only in how the server is started."""
    manifest: dict[str, Any] = json.loads((REPO_ROOT / "manifest.json").read_text(encoding="utf-8"))
    env = dict(manifest["server"]["mcp_config"]["env"])
    env.pop("PYTHONPATH")
    manifest["manifest_version"] = "0.4"
    manifest["server"] = {
        "type": "uv",
        "entry_point": ENTRY_POINT,
        "mcp_config": {
            "command": "uv",
            "args": [
                "run",
                "--directory",
                "${__dirname}",
                "--frozen",
                "--python",
                "3.13",
                ENTRY_POINT,
            ],
            "env": env,
        },
    }
    manifest["compatibility"] = {
        "platforms": ["darwin", "win32", "linux"],
        "runtimes": {"python": ">=3.13,<3.14"},
    }
    return manifest


def build(out: Path) -> None:
    """Write the bundle to ``out``."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in FILES:
            shutil.copy(REPO_ROOT / name, root / name)
        shutil.copytree(
            REPO_ROOT / "src" / "mcp_unifi",
            root / "src" / "mcp_unifi",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        (root / "manifest.json").write_text(
            json.dumps(bundle_manifest(), indent=2) + "\n", encoding="utf-8"
        )
        # Locked for every platform at once, with hashes. requirements.lock is
        # resolved for Linux only and has no Windows packages.
        subprocess.run(["uv", "lock", "--python", "3.13"], cwd=root, check=True)  # noqa: S607
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as bundle:
            for path in sorted(p for p in root.rglob("*") if p.is_file()):
                bundle.write(path, path.relative_to(root).as_posix())
    print(f"wrote {out} ({out.stat().st_size // 1024} KiB)")


def launch_command(
    manifest: dict[str, Any], root: Path, home: Path
) -> tuple[list[str], dict[str, str]]:
    """The declared command and environment with the form left at its defaults."""
    values = {"__dirname": str(root), "HOME": str(home)}
    for key, field in manifest["user_config"].items():
        default = field.get("default", "")
        values[f"user_config.{key}"] = (
            str(default).lower() if isinstance(default, bool) else str(default)
        )

    def fill(text: str) -> str:
        return re.sub(r"\$\{([^}]+)\}", lambda match: values[match[1]], text)

    config = manifest["server"]["mcp_config"]
    command = [config["command"], *(fill(arg) for arg in config["args"])]
    return command, {name: fill(value) for name, value in config["env"].items()}


def smoke(bundle: Path) -> None:
    """Start the bundle as its manifest says and list its tools over stdio."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        root, home, cwd = Path(tmp, "bundle"), Path(tmp, "home"), Path(tmp, "cwd")
        home.mkdir()
        cwd.mkdir()
        with zipfile.ZipFile(bundle) as archive:
            archive.extractall(root)
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        command, env = launch_command(manifest, root, home)
        process = subprocess.Popen(  # noqa: S603
            command,
            cwd=cwd,
            env={**os.environ, **env},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        watchdog = threading.Timer(START_TIMEOUT_SECONDS, process.kill)
        watchdog.start()
        try:
            info = _request(
                process,
                1,
                "initialize",
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "mcpb-smoke", "version": "1"},
                },
            )["serverInfo"]
            _send(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            tools = {tool["name"] for tool in _request(process, 2, "tools/list", {})["tools"]}
            called = _request(process, 3, "tools/call", {"name": "list_devices", "arguments": {}})
        finally:
            watchdog.cancel()
            process.kill()
            process.wait()
    if "list_devices" not in tools or called.get("isError"):
        raise SystemExit("smoke test failed: list_devices is missing or returned an error")
    if "create_vlan" in tools:
        raise SystemExit("smoke test failed: the form's defaults did not start read-only")
    print(f"{sys.platform}: {info['name']} started, {len(tools)} read-only tools, one call ran")


def _send(process: subprocess.Popen[str], message: dict[str, Any]) -> None:
    assert process.stdin is not None
    process.stdin.write(json.dumps(message) + "\n")
    process.stdin.flush()


def _request(
    process: subprocess.Popen[str], number: int, method: str, params: dict[str, Any]
) -> dict[str, Any]:
    _send(process, {"jsonrpc": "2.0", "id": number, "method": method, "params": params})
    assert process.stdout is not None
    for line in process.stdout:
        reply = json.loads(line)
        if reply.get("id") == number:
            if "result" not in reply:
                raise SystemExit(f"smoke test failed: {method} answered {reply.get('error')}")
            result: dict[str, Any] = reply["result"]
            return result
    raise SystemExit(f"smoke test failed: the server exited before it answered {method}")


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("action", choices=["build", "smoke"])
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    (build if args.action == "build" else smoke)(args.bundle)


if __name__ == "__main__":
    main()

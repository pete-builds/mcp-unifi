"""Run the documented Docker installs against a locally built image.

    python3 scripts/smoke_docker_install.py mcp-unifi:ci

Each command is taken from the docs as written and run by bash. The image under
test is tagged with the name the command uses, so nothing is pulled. An install
passes when ``/health`` answers, a client with the token gets a ``tools/list``,
and a request without the token is refused. Examples that need a gateway
(``STUB_MODE=false``) or a mounted file are not run.

Needs Docker on Linux (the client runs on the host network) and port 3714 free,
and removes what it starts. Used by ``ci.yml``.
"""

from __future__ import annotations

import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
URL = "http://localhost:3714"
START_SECONDS = 60

#: A documented ``docker run`` of the published image, with its continuation lines.
DOCKER_RUN_RE = re.compile(
    r"docker\s+run(?:[^\n]*\\\s*\n[^\n]*)*[^\n]*"
    r"ghcr\.io/pete-builds/mcp-unifi(?::[^\s]+)?",
)

#: Lists the tools with the client library inside the image, so the host needs none.
CLIENT = f"""
import asyncio, os
from fastmcp import Client
async def main():
    async with Client("{URL}/mcp", auth=os.environ["TOKEN"]) as client:
        names = {{tool.name for tool in await client.list_tools()}}
    assert "list_devices" in names, sorted(names)
    print(f"tools/list answered with {{len(names)}} tools")
asyncio.run(main())
"""


def runnable_examples(paths: Iterable[Path]) -> dict[str, str]:
    """Each distinct ``docker run`` that works with no gateway, and the page it is on."""
    found: dict[str, str] = {}
    for path in paths:
        for match in DOCKER_RUN_RE.finditer(path.read_text(encoding="utf-8")):
            command = re.sub(r"\\\n\s*", "\\\n  ", match.group(0))
            if "STUB_MODE=true" in command and " -v " not in command:
                found.setdefault(command, str(path.relative_to(REPO_ROOT)))
    return found


def docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args], check=True, stdout=subprocess.PIPE, text=True, cwd=REPO_ROOT
    ).stdout.strip()


def status(path: str) -> int:
    """The HTTP status of a request that carries no token; 0 when nothing answers."""
    try:
        with urllib.request.urlopen(URL + path, timeout=5) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError:
        return 0


def starts(command: str, token: str) -> bool:
    """Run ``command`` as a reader would, and wait for the server to answer.

    A server that refuses to start exits, so the wait also ends when the command
    is over and no container is left. Compose restarts it, and runs out the time.
    """
    env = {**os.environ, "MCP_UNIFI_TOKEN": token}
    shell = subprocess.Popen(["bash", "-c", command], env=env, cwd=REPO_ROOT)
    deadline = time.monotonic() + START_SECONDS
    while time.monotonic() < deadline:
        if status("/health") == 200:
            return True
        if shell.poll() is not None and not docker("ps", "-q", "--filter", "publish=3714"):
            return False
        time.sleep(1)
    return False


def stop() -> None:
    for container in docker("ps", "-aq", "--filter", "publish=3714").split():
        subprocess.run(["docker", "logs", "--tail", "20", container], check=False)
        docker("rm", "-f", container)


def check(name: str, command: str, image: str, token: str) -> None:
    print(f"::group::{name}\n{command}", flush=True)
    try:
        if not starts(command, token):
            raise SystemExit(f"::error::{name}: the documented command did not start a server")
        if (refused := status("/mcp")) != 401:
            raise SystemExit(f"::error::{name}: /mcp without a token gave {refused}, not 401")
        client = ["run", "--rm", "--network", "host", "-e", f"TOKEN={token}"]
        print(docker(*client, "--entrypoint", "python", image, "-c", CLIENT))
    finally:
        stop()
        print("::endgroup::", flush=True)


def main(image: str) -> None:
    pages = [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs/site/src").rglob("*.md*"))]
    examples = runnable_examples(pages)
    if not examples:
        raise SystemExit("::error::no documented docker run command found: the pattern is broken")
    docker("tag", image, "ghcr.io/pete-builds/mcp-unifi:latest")
    token = secrets.token_hex(32)
    for command, page in examples.items():
        check(f"docker run ({page})", command, image, token)

    # The control: with no token the same command must not start a server, or the
    # checks above would pass for something else that answers on the port.
    try:
        if starts(next(iter(examples)), ""):
            raise SystemExit("::error::control failed: a server started without a token")
    finally:
        stop()
    print("control passed: without a token no server starts")

    env_file = REPO_ROOT / ".env"
    if env_file.exists():
        raise SystemExit("::error::.env exists; this check writes its own, so move it away")
    template = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    blank = "\nMCP_UNIFI_AUTH_TOKENS=\n"
    if blank not in template:
        raise SystemExit("::error::.env.example has no empty MCP_UNIFI_AUTH_TOKENS= line to fill")
    env_file.write_text(template.replace(blank, f"{blank.rstrip()}{token}\n"), encoding="utf-8")
    try:
        docker("tag", image, docker("compose", "config", "--images"))
        check("docker compose (docs: install/docker)", "docker compose up -d", image, token)
        docker("compose", "down")
    finally:
        env_file.unlink()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke_docker_install.py IMAGE")
    main(sys.argv[1])

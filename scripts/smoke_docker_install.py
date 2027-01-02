"""Run the documented Docker installs against a locally built image.

    python3 scripts/smoke_docker_install.py mcp-unifi:ci

Each ``docker run`` in the docs is run by bash as written, apart from two things:
the image name becomes a tag of this run's own, and a label marks the container.
An install passes when ``/health`` answers, a client with the token gets a
``tools/list``, and a request without the token is refused. An example that is
neither run nor named in :data:`NOT_RUN` fails the check.

Needs Docker on Linux (the client runs on the host network). It stops at the start
if port 3714 is in use, and removes only the containers that carry its own label.
Used by ``ci.yml``.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Iterable, Mapping
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PORT = 3714
URL = f"http://localhost:{PORT}"
START_SECONDS = 60.0
#: Longest any one docker command, the client container included, may take.
DOCKER_SECONDS = 120.0

#: The image name every documented command must use.
IMAGE = "ghcr.io/pete-builds/mcp-unifi:latest"

#: This run's own image tag and container label. Nothing else is tagged or removed.
RUN_ID = secrets.token_hex(6)
TAG = f"mcp-unifi-smoke:{RUN_ID}"
LABEL_KEY = "mcp-unifi-smoke"
LABEL = f"{LABEL_KEY}={RUN_ID}"

#: What the server says when it refuses to start without a token.
STARTUP_REFUSAL = "HTTP transport requires MCP_UNIFI_AUTH_TOKENS"

#: What may stand between two words of a command: blanks and continued lines.
_GAP = r"(?:[ \t]|\\[ \t]*\n)+"
_DOCKER_RUN = rf"docker{_GAP}(?:container{_GAP})?run{_GAP}"
#: A documented ``docker run`` command, with its continuation lines. Any image, so
#: that a wrong image name is found and not skipped. A backtick before it makes it a
#: mention in a sentence.
DOCKER_RUN_RE = re.compile(rf"(?<!`){_DOCKER_RUN}(?=[-\w\"$<])(?:[^\n]*\\[ \t]*\n)*[^\n]*")

_DOCS = "docs/site/src/content/docs"
#: The documented commands that are not run: (page, heading above it) -> why.
NOT_RUN: Mapping[tuple[str, str], str] = {
    (f"{_DOCS}/install/docker.md", "Switch to real mode"): "needs a gateway",
    (f"{_DOCS}/install/docker.md", "Enable Protect and Access"): "needs a gateway",
    (f"{_DOCS}/guides/multi-site.md", "Docker example"): "needs two gateways",
    (f"{_DOCS}/guides/multi-site.md", "Stub mode with two controllers"): "needs a mounted file",
}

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


def runnable_examples(
    paths: Iterable[Path], not_run: Mapping[tuple[str, str], str] = NOT_RUN
) -> dict[str, str]:
    """Each distinct ``docker run`` to run, and the page it is on.

    Raises:
        SystemExit: a command that can be neither run nor matched with exactly one
            entry of ``not_run``, or an entry that matches no command.
    """
    found: dict[str, str] = {}
    unused = set(not_run)
    for path in paths:
        page, text = str(path.relative_to(REPO_ROOT)), path.read_text(encoding="utf-8")
        for match in DOCKER_RUN_RE.finditer(text):
            if re.search(r"\\[ \t]+\n", match.group(0)):
                raise SystemExit(
                    f"::error::{page}: blanks after a backslash end the command there:\n"
                    f"{match.group(0)}"
                )
            command = re.sub(r"\\\n\s*", "\\\n  ", match.group(0)).rstrip()
            headings = re.findall(r"^##+ (.+)$", text[: match.start()], re.MULTILINE)
            entry = (page, headings[-1].strip() if headings else "")
            if not command.endswith(f" {IMAGE}"):
                raise SystemExit(f"::error::{page}: the command does not run {IMAGE}:\n{command}")
            if entry in unused:
                unused.remove(entry)
            elif " -e STUB_MODE=true " in command and " -v " not in command:
                found.setdefault(command, page)
            else:
                raise SystemExit(
                    f"::error::{page}: this command is not run (it needs STUB_MODE=true and no "
                    f"mounted file) and NOT_RUN does not name it:\n{command}"
                )
    if unused:
        raise SystemExit(f"::error::NOT_RUN names commands the docs no longer have: {unused}")
    return found


def docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        cwd=REPO_ROOT,
        timeout=DOCKER_SECONDS,
    ).stdout.strip()


def require_free_port() -> None:
    """Stop before anything is started when something already uses the port."""
    with socket.socket() as probe:
        try:
            probe.bind(("", PORT))
            taken = bool(docker("ps", "-q", "--filter", f"publish={PORT}"))
        except OSError:
            taken = True
    if taken:
        raise SystemExit(f"::error::port {PORT} is in use. This check never stops what it finds")


def own_containers(*options: str) -> list[str]:
    return docker("ps", "-q", *options, "--filter", f"label={LABEL}").split()


def status(path: str) -> int:
    """The HTTP status of a request that carries no token; 0 when nothing answers."""
    try:
        with urllib.request.urlopen(URL + path, timeout=5) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError:
        return 0


def as_run(command: str) -> str:
    """The documented command with this run's label and image tag."""
    labelled = re.sub(rf"^{_DOCKER_RUN}", f"docker run --pull never --label {LABEL} ", command)
    return labelled.replace(IMAGE, TAG)


def starts(command: str, env: Mapping[str, str]) -> bool:
    """Run ``command`` as a reader would, and wait for our own container to answer.

    A server that refuses to start exits, so the wait also ends when the command
    is over and no container is left. Compose restarts it, and runs out the time.
    """
    shell = subprocess.Popen(["bash", "-c", command], env={**os.environ, **env}, cwd=REPO_ROOT)
    deadline = time.monotonic() + START_SECONDS
    while time.monotonic() < deadline:
        over = shell.poll() is not None  # before the list, or a quick `-d` is missed
        running = own_containers()
        if running and status("/health") == 200:
            return True
        if over and not running:
            return False
        time.sleep(1)
    return False


def stop() -> None:
    """Remove the containers this run created, and no other.

    Raises:
        SystemExit: one could not be removed. The others are removed first.
    """
    left = []
    for container in own_containers("-a"):
        with contextlib.suppress(subprocess.TimeoutExpired):  # the log is only to read
            subprocess.run(
                ["docker", "logs", "--tail", "20", container], check=False, timeout=DOCKER_SECONDS
            )
        try:
            docker("rm", "-f", container)
        except subprocess.SubprocessError:
            left.append(container)
    if left:
        raise SystemExit(f"::error::could not remove {', '.join(left)}")


def check(name: str, command: str, env: Mapping[str, str], token: str) -> None:
    print(f"::group::{name}\n{command}", flush=True)
    try:
        if not starts(command, env):
            raise SystemExit(f"::error::{name}: the documented command did not start a server")
        if (refused := status("/mcp")) != 401:
            raise SystemExit(f"::error::{name}: /mcp without a token gave {refused}, not 401")
        client = ["run", "--rm", "--label", LABEL, "--network", "host", "-e", f"TOKEN={token}"]
        try:
            print(docker(*client, "--entrypoint", "python", TAG, "-c", CLIENT))
        except subprocess.TimeoutExpired:
            raise SystemExit(f"::error::{name}: the client got no tools/list in time") from None
    finally:
        stop()
        print("::endgroup::", flush=True)


def control(command: str) -> None:
    """With no token the same command must fail, and for that reason only.

    Otherwise the checks would pass for something else that answers on the port. A
    Docker failure or a command that never ends proves nothing, so neither counts.
    """
    with tempfile.TemporaryFile("w+", encoding="utf-8") as output:
        shell = subprocess.Popen(
            ["bash", "-c", command],
            env={**os.environ, "MCP_UNIFI_TOKEN": ""},
            cwd=REPO_ROOT,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        try:
            code = shell.wait(timeout=START_SECONDS)
        except subprocess.TimeoutExpired:
            shell.kill()
            raise SystemExit("::error::control failed: still running without a token") from None
        finally:
            stop()
        output.seek(0)
        said = output.read()
    if code == 0 or STARTUP_REFUSAL not in said:
        raise SystemExit(f"::error::control failed: exit {code}, not the token error:\n{said}")
    print("control passed: without a token the server refuses to start, and says why")


def check_compose(token: str) -> None:
    """``docker compose up -d`` as documented, in a project of this run's own."""
    env_file = REPO_ROOT / ".env"
    template = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    blank = "\nMCP_UNIFI_AUTH_TOKENS=\n"
    if blank not in template:
        raise SystemExit("::error::.env.example has no empty MCP_UNIFI_AUTH_TOKENS= line to fill")
    own = {
        "image": TAG,
        "pull_policy": "never",
        "container_name": f"{LABEL_KEY}-{RUN_ID}",
        "labels": {LABEL_KEY: RUN_ID},
    }
    with tempfile.TemporaryDirectory() as folder:
        override = Path(folder) / "override.json"
        override.write_text(json.dumps({"services": {"mcp-unifi": own}}), encoding="utf-8")
        env = {
            "COMPOSE_PROJECT_NAME": f"{LABEL_KEY}-{RUN_ID}",
            "COMPOSE_FILE": f"{REPO_ROOT / 'docker-compose.yml'}{os.pathsep}{override}",
        }
        filled = template.replace(blank, f"{blank.rstrip()}{token}\n")
        try:
            created = env_file.open("x", encoding="utf-8")  # never a file that is there already
        except FileExistsError:
            raise SystemExit(
                "::error::.env exists; this check writes its own, so move it away"
            ) from None
        try:
            with created:
                created.write(filled)
            try:
                check("docker compose (docs: install/docker)", "docker compose up -d", env, token)
            finally:
                subprocess.run(
                    ["docker", "compose", "down"],
                    check=False,
                    env={**os.environ, **env},
                    cwd=REPO_ROOT,
                    timeout=DOCKER_SECONDS,
                )
        finally:
            env_file.unlink(missing_ok=True)


def main(image: str) -> None:
    pages = [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs/site/src").rglob("*.md*"))]
    examples = runnable_examples(pages)
    foreground = [command for command in examples if " -d " not in command]
    if not foreground:
        raise SystemExit("::error::no documented docker run in the foreground to run")
    require_free_port()
    token = secrets.token_hex(32)
    docker("tag", image, TAG)
    try:
        for command, page in examples.items():
            check(f"docker run ({page})", as_run(command), {"MCP_UNIFI_TOKEN": token}, token)
        # In the foreground, so that the refusal is on the command's own output.
        control(as_run(foreground[0]))
        check_compose(token)
    finally:
        docker("rmi", TAG)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke_docker_install.py IMAGE")
    main(sys.argv[1])

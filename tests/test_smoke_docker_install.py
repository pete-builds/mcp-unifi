"""The Docker smoke check removes only what it started and passes only what it ran.

Every test runs against a fake ``docker`` command. No test starts, stops or
looks at a real container.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.test_docs_drift import CI_WORKFLOW, smoke_docker_install

#: A ``docker`` that keeps its containers in a JSON file and logs each call.
FAKE_DOCKER = """#!{python}
import contextlib, fcntl, json, os, pathlib, sys, time
home = pathlib.Path({home!r})
state = json.loads((home / "state.json").read_text())
args = sys.argv[1:]
with (home / "calls.jsonl").open("a") as log:
    log.write(json.dumps(args) + "\\n")

@contextlib.contextmanager
def changing():
    '''The containers as they are now. Calls run in parallel, so one at a time
    changes them, and the file is replaced whole: a reader never finds it empty.'''
    with (home / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        now = json.loads((home / "state.json").read_text())
        yield now["containers"]
        (home / "state.new").write_text(json.dumps(now))
        os.replace(home / "state.new", home / "state.json")

if any(" ".join(args).startswith(one) for one in state["hangs"]):
    time.sleep(20)
if args[0] == "rm" and args[-1] in state["stuck"]:
    sys.exit(1)

def options(name):
    return [args[i + 1] for i, arg in enumerate(args) if arg == name]

if args[0] == "ps":
    wanted = options("--filter")
    for name, box in state["containers"].items():
        facts = [f"publish={{box['publish']}}", f"label={{box['label']}}"]
        if all(one in facts for one in wanted):
            print(name)
elif args[0] == "rm":
    with changing() as containers:
        del containers[args[-1]]
elif args[0] == "run" and "--entrypoint" in args:
    time.sleep(state["client_seconds"])
    print("tools/list answered")
elif args[0] == "run":
    token = [v.split("=", 1)[1] for v in options("-e") if "AUTH_TOKENS=" in v]
    if token == [""]:
        print(state["refusal"], file=sys.stderr)
        time.sleep(state["refusal_seconds"])
        sys.exit(state["refusal_code"])
    label = (options("--label") or [""])[0]
    with changing() as containers:
        containers[f"made{{os.getpid()}}"] = {{"publish": 3714, "label": label}}
elif args[:2] == ["compose", "up"]:
    override = json.loads(pathlib.Path(os.environ["COMPOSE_FILE"].split(os.pathsep)[1]).read_text())
    own = override["services"]["mcp-unifi"]
    (key, value), = own["labels"].items()
    with changing() as containers:
        containers["composed"] = {{"publish": 3714, "label": f"{{key}}={{value}}"}}
"""

LIVE = {"publish": 3714, "label": "somebody=else"}
RUN = (
    "docker run --rm -p 3714:3714 \\\n  -e STUB_MODE=true \\\n"
    '  -e MCP_UNIFI_AUTH_TOKENS="$MCP_UNIFI_TOKEN" \\\n  ghcr.io/pete-builds/mcp-unifi:latest'
)
PAGE = f"# Title\n\n## Quickstart\n\n```bash\n{RUN}\n```\n"


class Docker:
    """The fake's state, for a test to set and read."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.write(
            containers={},
            client_seconds=0,
            hangs=[],
            stuck=[],
            refusal=f"ConfigurationError: {smoke_docker_install.STARTUP_REFUSAL}.",
            refusal_code=1,
            refusal_seconds=0,
        )

    def read(self) -> dict[str, Any]:
        state: dict[str, Any] = json.loads((self.home / "state.json").read_text())
        return state

    def write(self, **changes: Any) -> None:
        held = self.read() if (self.home / "state.json").exists() else {}
        (self.home / "state.json").write_text(json.dumps({**held, **changes}))

    def calls(self) -> list[list[str]]:
        log = self.home / "calls.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


@pytest.fixture
def docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Docker]:
    """A fake docker first on PATH, and a repository with one documented command."""
    home = tmp_path / "fake"
    home.mkdir()
    fake = home / "docker"
    fake.write_text(FAKE_DOCKER.format(python=sys.executable, home=str(home)))
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{home}:/usr/bin:/bin")
    repo = tmp_path / "repo"
    (repo / "docs/site/src").mkdir(parents=True)
    (repo / "README.md").write_text(PAGE)
    (repo / ".env.example").write_text("A=1\nMCP_UNIFI_AUTH_TOKENS=\n")
    monkeypatch.setattr(smoke_docker_install, "REPO_ROOT", repo)
    monkeypatch.setattr(smoke_docker_install, "START_SECONDS", 5.0)
    with smoke_docker_install.socket.socket() as probe:
        probe.bind(("", 0))
        monkeypatch.setattr(smoke_docker_install, "PORT", probe.getsockname()[1])
    monkeypatch.setattr(
        smoke_docker_install, "status", lambda path: 200 if path == "/health" else 401
    )
    monkeypatch.setattr(smoke_docker_install.runnable_examples, "__defaults__", ({},))
    yield Docker(home)


def test_the_fake_keeps_every_change_of_parallel_calls(docker: Docker) -> None:
    """The check lists containers while its command starts one, so the fake has to cope."""
    docker.write(containers={f"old{n}": LIVE for n in range(15)})
    calls = [
        subprocess.Popen([docker.home / "docker", *args], stdout=subprocess.DEVNULL)  # noqa: S603
        for n in range(15)
        for args in (["run", "--label", f"new={n}"], ["ps", "-q"], ["rm", "-f", f"old{n}"])
    ]
    assert [call.wait(timeout=60) for call in calls] == [0] * len(calls)
    labels = sorted(box["label"] for box in docker.read()["containers"].values())
    assert labels == sorted(f"new={n}" for n in range(15))


def test_only_containers_of_this_run_are_removed(docker: Docker) -> None:
    own = {"publish": 3714, "label": smoke_docker_install.LABEL}
    docker.write(containers={"live": LIVE, "ours": own})
    smoke_docker_install.stop()
    assert list(docker.read()["containers"]) == ["live"]


def test_every_container_is_removed_when_its_log_cannot_be_read(
    docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    own = {"publish": 3714, "label": smoke_docker_install.LABEL}
    docker.write(containers={"live": LIVE, "one": own, "two": own}, hangs=["logs"])
    monkeypatch.setattr(smoke_docker_install, "DOCKER_SECONDS", 2.0)
    smoke_docker_install.stop()
    assert list(docker.read()["containers"]) == ["live"]


@pytest.mark.parametrize("fault", [{"stuck": ["one"]}, {"hangs": ["rm -f one"]}])
def test_a_container_that_stays_is_reported_after_the_others_are_removed(
    docker: Docker, fault: dict[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    own = {"publish": 3714, "label": smoke_docker_install.LABEL}
    docker.write(containers={"one": own, "two": own}, **fault)
    monkeypatch.setattr(smoke_docker_install, "DOCKER_SECONDS", 2.0)
    with pytest.raises(SystemExit, match="could not remove one"):
        smoke_docker_install.stop()
    assert list(docker.read()["containers"]) == ["one"]


def test_the_env_file_is_removed_when_compose_does_not_stop(
    docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker.write(hangs=["compose down"])
    monkeypatch.setattr(smoke_docker_install, "DOCKER_SECONDS", 2.0)
    with pytest.raises(smoke_docker_install.subprocess.TimeoutExpired):
        smoke_docker_install.check_compose("t")
    assert ["compose", "down"] in docker.calls()
    assert not (smoke_docker_install.REPO_ROOT / ".env").exists()


def test_an_env_file_that_is_there_stays_as_it_is(docker: Docker) -> None:
    env_file = smoke_docker_install.REPO_ROOT / ".env"
    env_file.write_text("MINE=1\n")
    with pytest.raises(SystemExit, match="env exists"):
        smoke_docker_install.check_compose("t")
    assert env_file.read_text() == "MINE=1\n"
    assert docker.calls() == []


def test_an_env_link_without_a_target_stays_as_it_is(docker: Docker) -> None:
    env_file = smoke_docker_install.REPO_ROOT / ".env"
    target = docker.home / "elsewhere"
    env_file.symlink_to(target)
    with pytest.raises(SystemExit, match="env exists"):
        smoke_docker_install.check_compose("t")
    assert env_file.is_symlink() and not target.exists()
    assert docker.calls() == []


@pytest.mark.parametrize("seen_by", ["docker", "the host"])
def test_a_port_in_use_stops_the_check_before_it_starts_anything(
    docker: Docker, seen_by: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    with smoke_docker_install.socket.socket() as other:
        if seen_by == "docker":
            port = smoke_docker_install.PORT
            docker.write(containers={"live": {**LIVE, "publish": port}})
        else:
            other.bind(("", 0))
            other.listen()
            monkeypatch.setattr(smoke_docker_install, "PORT", other.getsockname()[1])
        before = docker.read()
        with pytest.raises(SystemExit, match="in use"):
            smoke_docker_install.main("image:ci")
    assert docker.read() == before
    assert all(call[0] == "ps" for call in docker.calls())


def test_a_whole_run_leaves_other_containers_and_tags_alone(docker: Docker) -> None:
    docker.write(containers={"other": {"publish": 1, "label": "somebody=else"}})
    smoke_docker_install.main("image:ci")
    assert list(docker.read()["containers"]) == ["other"]
    tag = smoke_docker_install.TAG
    calls = docker.calls()
    assert [c for c in calls if c[0] in ("tag", "rmi")] == [["tag", "image:ci", tag], ["rmi", tag]]
    assert not any("ghcr.io" in arg for call in calls for arg in call)
    assert ["compose", "up", "-d"] in calls and ["compose", "down"] in calls
    assert not (smoke_docker_install.REPO_ROOT / ".env").exists()


def test_another_server_on_the_port_does_not_pass_for_ours(docker: Docker) -> None:
    """``/health`` answers, but no container of this run is there."""
    assert smoke_docker_install.starts("true", {}) is False


def test_our_tag_is_removed_when_an_example_fails(
    docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(smoke_docker_install, "status", lambda path: 200)
    with pytest.raises(SystemExit, match="without a token gave 200"):
        smoke_docker_install.main("image:ci")
    assert docker.read()["containers"] == {}
    assert docker.calls()[-1] == ["rmi", smoke_docker_install.TAG]


def test_the_control_accepts_the_token_error(docker: Docker) -> None:
    smoke_docker_install.control(smoke_docker_install.as_run(RUN))


@pytest.mark.parametrize(
    "state",
    [
        {"refusal": "docker: no such image", "refusal_code": 125},
        {"refusal_code": 0},
        {"refusal_seconds": 20},
    ],
    ids=["docker failed", "it did not fail", "it never ended"],
)
def test_the_control_accepts_nothing_else(
    docker: Docker, state: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    docker.write(**state)
    monkeypatch.setattr(smoke_docker_install, "START_SECONDS", 1.0)
    with pytest.raises(SystemExit, match="control failed"):
        smoke_docker_install.control(smoke_docker_install.as_run(RUN))


def test_a_client_that_hangs_fails_the_check(
    docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker.write(client_seconds=20)
    monkeypatch.setattr(smoke_docker_install, "DOCKER_SECONDS", 2.0)
    with pytest.raises(SystemExit, match="in time"):
        smoke_docker_install.check(
            "x", smoke_docker_install.as_run(RUN), {"MCP_UNIFI_TOKEN": "t"}, "t"
        )
    assert docker.read()["containers"] == {}


@pytest.mark.parametrize(
    ("right", "wrong"),
    [
        ("STUB_MODE=true", "STUB_MOD=true"),
        ("STUB_MODE=true", "STUB_MODE=false"),
        ("pete-builds/mcp-unifi:latest", "pete-build/mcp-unifi:latest"),
        ("mcp-unifi:latest", "mcp-unifi"),
        ("--rm", "--rm -v ./a:/a"),
    ],
)
def test_an_example_that_cannot_be_run_fails(docker: Docker, right: str, wrong: str) -> None:
    page = smoke_docker_install.REPO_ROOT / "README.md"
    assert smoke_docker_install.runnable_examples([page]) == {RUN: "README.md"}
    page.write_text(PAGE + PAGE.replace(right, wrong))
    with pytest.raises(SystemExit, match=r"README\.md"):
        smoke_docker_install.runnable_examples([page])


def test_the_skip_list_names_exactly_one_command_each(docker: Docker) -> None:
    page = smoke_docker_install.REPO_ROOT / "README.md"
    broken = PAGE.replace("STUB_MODE=true", "STUB_MODE=false")
    skip = {("README.md", "Quickstart"): "needs a gateway"}
    page.write_text(broken)
    assert smoke_docker_install.runnable_examples([page], skip) == {}
    page.write_text(broken + broken)
    with pytest.raises(SystemExit, match="NOT_RUN does not name it"):
        smoke_docker_install.runnable_examples([page], skip)
    page.write_text("nothing here\n")
    with pytest.raises(SystemExit, match="no longer have"):
        smoke_docker_install.runnable_examples([page], skip)


def test_ci_lints_the_script_and_limits_its_time() -> None:
    ci = CI_WORKFLOW.read_text(encoding="utf-8")
    script = "scripts/smoke_docker_install.py"
    for tool in ("ruff check", "ruff format --check", "mypy"):
        (line,) = [one for one in ci.splitlines() if f"run: {tool} " in one]
        assert script in line, f"{tool} does not read {script}"
    job = ci[ci.index("  build-and-scan:") :]
    assert "    timeout-minutes: " in job[: job.index("    steps:")]
    assert "        timeout-minutes: " in job[job.index("Documented Docker installs") :]


#: Ways the start of the command can be written. The second one breaks in a shell, so
#: the check has to find it, and fail.
SPELLINGS = {
    "line-break-after-run": "docker run \\\n  --rm",
    "spaces-after-the-backslash": "docker run \\  \n  --rm",
    "container-run": "docker container run --rm",
    "container-run-and-line-break": "docker container run \\\n  --rm",
}


@pytest.mark.parametrize("start", SPELLINGS.values(), ids=SPELLINGS.keys())
def test_a_command_is_found_however_its_start_is_written(docker: Docker, start: str) -> None:
    page = smoke_docker_install.REPO_ROOT / "README.md"
    page.write_text(PAGE.replace("docker run --rm", start))
    (match,) = smoke_docker_install.DOCKER_RUN_RE.finditer(page.read_text())
    assert match[0].startswith(start) and match[0].endswith("mcp-unifi:latest")
    if start == SPELLINGS["spaces-after-the-backslash"]:
        with pytest.raises(SystemExit, match=r"README\.md: blanks after a backslash"):
            smoke_docker_install.runnable_examples([page])
        return
    (command,) = smoke_docker_install.runnable_examples([page])
    # Without the label the check could not find, and remove, its own container.
    labelled = f"docker run --pull never --label {smoke_docker_install.LABEL} "
    assert smoke_docker_install.as_run(command).startswith(labelled)


@pytest.mark.parametrize("blanks", [" ", "\t", "  "], ids=["space", "tab", "two-spaces"])
@pytest.mark.parametrize("skipped", [False, True], ids=["run", "named-in-NOT_RUN"])
def test_blanks_after_a_backslash_in_mid_command_fail(
    docker: Docker, blanks: str, skipped: bool
) -> None:
    """A shell ends the command there, so a reader's copy of it does not work."""
    page = smoke_docker_install.REPO_ROOT / "README.md"
    good = "STUB_MODE=true \\\n"
    assert good in PAGE
    page.write_text(PAGE.replace(good, f"STUB_MODE=true \\{blanks}\n"))
    skip = {("README.md", "Quickstart"): "needs a gateway"} if skipped else {}
    with pytest.raises(SystemExit, match="blanks after a backslash"):
        smoke_docker_install.runnable_examples([page], skip)


@pytest.mark.parametrize(
    "text",
    [
        "`docker run` starts it",
        "docker run\nit",
        "docker running -d",
        "with docker run (or Compose)",
        "either docker run / Compose",
    ],
)
def test_a_mention_in_a_sentence_is_not_a_command(text: str) -> None:
    assert smoke_docker_install.DOCKER_RUN_RE.search(text) is None

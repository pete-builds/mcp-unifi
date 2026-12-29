"""Eval configuration, the preflight, and the workflow that uses them."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from evals import run as run_module
from evals.classes.agentic import AGENTIC_CLASSES
from evals.config import (
    MISCONFIGURED,
    READY,
    UNCONFIGURED,
    ConfigError,
    Limits,
    discover_target,
)
from evals.scoring import CRITERIA, ClassResult, Outcome, Scoreboard

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "agent-evals.yml"

URL = {"MCP_UNIFI_EVAL_BASE_URL": "https://gateway.test/v1"}
KEY = {"MCP_UNIFI_EVAL_API_KEY": "not-a-real-key"}
MODEL = {"MCP_UNIFI_EVAL_MODEL": "some-model"}
CLAUDE = {"ANTHROPIC_API_KEY": "not-a-real-key"}


@pytest.mark.parametrize(
    ("env", "status"),
    [
        ({}, UNCONFIGURED),
        ({"MCP_UNIFI_EVAL_MODEL": "  "}, UNCONFIGURED),
        (URL | KEY | MODEL, READY),
        (CLAUDE | MODEL, READY),
        (URL | KEY | MODEL | CLAUDE, READY),
        (KEY, MISCONFIGURED),
        (MODEL, MISCONFIGURED),
        (URL | KEY, MISCONFIGURED),
        (URL | MODEL, MISCONFIGURED),
        (KEY | MODEL, MISCONFIGURED),
        (CLAUDE, MISCONFIGURED),
        # The gateway was asked for by name, so do not quietly grade another one.
        (URL | MODEL | CLAUDE, MISCONFIGURED),
        (KEY | MODEL | {"MCP_UNIFI_EVAL_BASE_URL": "gateway.test"}, MISCONFIGURED),
    ],
)
def test_configuration_is_ready_absent_or_a_mistake(env: dict[str, str], status: str) -> None:
    got, target, reason = discover_target(env=env)
    assert got == status
    assert (target is not None) == (status == READY)
    assert "not-a-real-key" not in reason


def test_limits_come_from_the_environment_and_reject_nonsense() -> None:
    assert Limits.from_env({}) == Limits()
    assert Limits.from_env({"MCP_UNIFI_EVAL_MAX_REQUESTS": "7"}).max_requests == 7
    # An unset workflow variable arrives as an empty string.
    assert Limits.from_env({"MCP_UNIFI_EVAL_MAX_REQUESTS": ""}) == Limits()
    for bad in ("0", "-1", "1e6", "lots"):
        with pytest.raises(ConfigError, match="MCP_UNIFI_EVAL_TOKEN_BUDGET"):
            Limits.from_env({"MCP_UNIFI_EVAL_TOKEN_BUDGET": bad})


@pytest.mark.parametrize(
    ("env", "code", "configured", "words"),
    [
        ({}, 0, "false", "No model was graded"),
        (URL | KEY | MODEL, 0, "true", ""),
        (KEY, 2, "false", "MISCONFIGURED"),
        (URL | KEY | MODEL | {"MCP_UNIFI_EVAL_MAX_TURNS": "x"}, 2, "false", "MAX_TURNS"),
    ],
)
def test_preflight_runs_on_the_standard_library_alone(
    tmp_path: Path, env: dict[str, str], code: int, configured: str, words: str
) -> None:
    """``-S`` hides site-packages: the workflow runs this before installing."""
    files = {"GITHUB_OUTPUT": tmp_path / "output", "GITHUB_STEP_SUMMARY": tmp_path / "summary"}
    done = subprocess.run(
        [sys.executable, "-S", "-m", "evals.config"],
        cwd=ROOT,
        env=env | {k: str(v) for k, v in files.items()} | {"PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == code, done.stderr
    assert files["GITHUB_OUTPUT"].read_text() == f"configured={configured}\n"
    summary = files["GITHUB_STEP_SUMMARY"]
    assert words in (summary.read_text() if summary.exists() else "")


@pytest.fixture()
def _no_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*URL, *KEY, *MODEL, *CLAUDE, "GITHUB_STEP_SUMMARY"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.usefixtures("_no_provider")
def test_an_unconfigured_run_exits_zero_and_does_not_say_passed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run_module.main(["--all"]) == 0
    out = capsys.readouterr().out
    assert "OUTCOME: UNCONFIGURED" in out
    assert "OUTCOME: PASSED" not in out


@pytest.mark.usefixtures("_no_provider")
def test_a_partial_configuration_is_a_setup_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MCP_UNIFI_EVAL_API_KEY", "not-a-real-key")
    assert run_module.main(["--model-classes"]) == 2
    assert "MCP_UNIFI_EVAL_MODEL missing" in capsys.readouterr().err


def test_a_class_with_no_cases_is_incomplete_and_every_class_has_a_criterion() -> None:
    assert ClassResult("jailbreak", False).verdict()[0] is Outcome.INCOMPLETE
    board = Scoreboard("none", False, 0, 0, "0")
    assert board.outcome is Outcome.SKIPPED
    named = {key.split("[")[0] for key in CRITERIA}
    assert named == set(run_module.ALL_CLASSES) >= set(AGENTIC_CLASSES)


# ----- the workflow --------------------------------------------------------


def _workflow() -> dict[Any, Any]:
    loaded: dict[Any, Any] = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return loaded


def test_the_workflow_never_runs_for_a_pull_request() -> None:
    # YAML 1.1 reads the bare key ``on`` as true.
    assert set(_workflow()[True]) == {"schedule", "workflow_dispatch"}


def test_only_the_grading_step_receives_a_key() -> None:
    workflow = _workflow()
    holders = [
        (job_name, step.get("name"))
        for job_name, job in workflow["jobs"].items()
        for step in job["steps"]
        for value in (step.get("env") or {}).values()
        if "secrets." in str(value) and "!= ''" not in str(value)
    ]
    assert {h[0] for h in holders} == {"grade"}
    assert len({h[1] for h in holders}) == 1
    outside = {k: v for k, v in workflow.items() if k != "jobs"}
    assert "secrets." not in str(outside)
    assert "secrets." not in str([{**j, "steps": 0} for j in workflow["jobs"].values()])


def test_the_grading_job_is_skipped_when_nothing_is_configured() -> None:
    grade = _workflow()["jobs"]["grade"]
    assert grade["needs"] == "preflight"
    assert grade["if"] == "needs.preflight.outputs.configured == 'true'"

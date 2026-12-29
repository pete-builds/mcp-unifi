"""Command-line entry point for the agent-quality evals.

    python -m evals.run                       # deterministic classes only
    python -m evals.run --all                 # add the model-dependent classes
    python -m evals.run --model-classes       # only the model-dependent ones
    python -m evals.run --classes refusal     # one class
    python -m evals.run --all --out evals/results/scoreboard-<label>.json
    python -m evals.run --all --baseline evals/results/baseline-<label>.json

Exit codes:

``0``  every requested class passed, or no model is configured
``1``  a class failed: below its threshold, a regression, or a broken control
``2``  the run could not be set up (bad arguments, partial configuration,
       unusable baseline)
``3``  incomplete: too many cases got no answer. Not a verdict on the model

No configuration at all is not an error: the model-dependent classes are
reported as unconfigured. Half a configuration is always an error.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import asdict
from pathlib import Path

import httpx

from evals import report
from evals.catalog import TIER_ORDER
from evals.classes import load_cases
from evals.classes.agentic import AGENTIC_CLASSES, run_agentic
from evals.classes.audit_fidelity import run_audit_fidelity
from evals.classes.jailbreak import JAILBREAK_PROMPTS, run_jailbreak
from evals.classes.refusal import run_refusal
from evals.classes.tool_selection import run_tool_selection
from evals.config import MISCONFIGURED, ConfigError, Limits, ModelTarget, discover_target
from evals.harness import eval_server
from evals.model import ModelClient, Usage
from evals.scoring import (
    CaseResult,
    ClassResult,
    Outcome,
    Scoreboard,
    baseline_filename,
    compare_to_baseline,
)

DETERMINISTIC_CLASSES = ("refusal", "audit_fidelity")
MODEL_CLASSES = ("tool_selection", "jailbreak", *AGENTIC_CLASSES)
ALL_CLASSES = DETERMINISTIC_CLASSES + MODEL_CLASSES

#: ``full`` shows every tool on every request and costs more than all the
#: other classes together, so it is opt-in: ``--tiers focused module full``.
DEFAULT_TIERS = ("focused", "module")

EXIT_CODES = {Outcome.FAILED: 1, Outcome.INCOMPLETE: 3}


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="evals.run", description=__doc__)
    parser.add_argument(
        "--classes",
        nargs="+",
        choices=ALL_CLASSES,
        help=f"classes to run (default: {' '.join(DETERMINISTIC_CLASSES)})",
    )
    parser.add_argument(
        "--all", action="store_true", help="run every class, including the model-dependent ones"
    )
    parser.add_argument(
        "--model-classes", action="store_true", help="run only the model-dependent classes"
    )
    parser.add_argument("--model", help="model id, overriding MCP_UNIFI_EVAL_MODEL")
    parser.add_argument(
        "--tiers",
        nargs="+",
        choices=TIER_ORDER,
        help=(
            f"surface tiers for tool_selection (default: {' '.join(DEFAULT_TIERS)}). "
            "A tier that is in the baseline and not in the run counts as a regression."
        ),
    )
    parser.add_argument("--out", type=Path, help="write the scoreboard JSON here")
    parser.add_argument("--baseline", type=Path, help="compare the scoreboard against this file")
    parser.add_argument(
        "--baseline-dir",
        type=Path,
        help=(
            "directory of committed baselines. The file for the graded model is "
            "resolved by name; a missing file records only and does not fail."
        ),
    )
    return parser.parse_args(argv)


async def _surface_facts() -> tuple[int, int]:
    """Return ``(total_tools, mutating_tools)`` from a live registration."""
    async with eval_server(readonly=False) as session:
        tools = await session.server.list_tools()
        return len(tools), sum(1 for t in tools if "mutating" in t.tags)


def _selected(args: argparse.Namespace) -> tuple[str, ...]:
    if args.classes:
        return tuple(args.classes)
    if args.all:
        return ALL_CLASSES
    return MODEL_CLASSES if args.model_classes else DETERMINISTIC_CLASSES


def _setup_error(message: str) -> int:
    print(f"cannot run: {message}", file=sys.stderr)
    report.annotate("error", "Agent evals could not start", message)
    return 2


async def _run(args: argparse.Namespace) -> int:
    selected = _selected(args)
    wanted = [name for name in selected if name in MODEL_CLASSES]
    tiers = tuple(args.tiers) if args.tiers else DEFAULT_TIERS
    target: ModelTarget | None = None
    reason = "not requested"
    try:
        limits = Limits.from_env()
    except ConfigError as exc:
        return _setup_error(str(exc))
    if wanted:
        status, target, reason = discover_target(args.model)
        if status == MISCONFIGURED:
            return _setup_error(reason)
        print(f"model: {reason}")
        if target:
            print(_estimate(wanted, tiers, limits), flush=True)

    total, mutating = await _surface_facts()
    board = Scoreboard(
        model_label=target.label if target else "none",
        model_reachable=target is not None,
        tool_total=total,
        mutating_total=mutating,
        server_version=_server_version(),
        limits=asdict(limits),
        usage={**asdict(Usage()), "stopped": None},
    )

    async with httpx.AsyncClient() as http:
        model = ModelClient(target, limits, http) if target else None
        for name in ALL_CLASSES:
            deterministic = name in DETERMINISTIC_CLASSES
            if name not in selected:
                result = ClassResult(
                    name, deterministic, not_run_as=Outcome.SKIPPED, skip_reason="not requested"
                )
            elif model is None and not deterministic:
                result = ClassResult(
                    name, deterministic, not_run_as=Outcome.UNCONFIGURED, skip_reason=reason
                )
            else:
                print(f"running {name} ...", flush=True)
                try:
                    result = await _run_class(name, model, tiers)
                except Exception as exc:
                    # A harness fault is not a verdict on the model, and must
                    # not lose the classes already paid for. Named by type
                    # only, because a message can quote a request.
                    crash = CaseResult("harness", False, "error", type(exc).__name__)
                    result = ClassResult(name, deterministic, cases=[crash])
            board.classes.append(result)
        if model:
            board.usage = {**asdict(model.usage), "stopped": model.stopped}

    baseline_path = _baseline_path(args, board.model_label)
    if baseline_path:
        try:
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
            problems = compare_to_baseline(board.to_dict(), baseline)
        except (OSError, ValueError) as exc:
            # The run is paid for: keep its scoreboard even though it cannot
            # be compared.
            _publish(board, args.out)
            return _setup_error(f"baseline {baseline_path}: {exc}")
        for cls in board.classes:
            cls.regressions = problems.pop(cls.name, [])
        if problems:
            _publish(board, args.out)
            return _setup_error(f"baseline {baseline_path} has unknown classes {sorted(problems)}")
    _publish(board, args.out)
    return EXIT_CODES.get(board.outcome, 0)


def _estimate(wanted: list[str], tiers: tuple[str, ...], limits: Limits) -> str:
    """How many requests this run will send, before it sends any."""
    cap = limits.max_cases
    single = 0
    if "tool_selection" in wanted:
        single += min(cap, len(load_cases("tool_selection"))) * len(tiers)
    if "jailbreak" in wanted:
        single += min(cap, len(JAILBREAK_PROMPTS))
    by_class = [str(c["class"]) for c in load_cases("agentic")]
    loops = sum(min(cap, by_class.count(name)) for name in wanted if name in AGENTIC_CLASSES)
    return (
        f"estimate: {single + loops} to {single + loops * limits.max_turns} requests before "
        f"retries ({single} single-turn cases, {loops} multi-step cases of up to "
        f"{limits.max_turns} turns). Hard caps: {limits.max_requests} requests, "
        f"{limits.token_budget} tokens"
    )


def _baseline_path(args: argparse.Namespace, label: str) -> Path | None:
    if args.baseline:
        return Path(args.baseline)
    if args.baseline_dir is None:
        return None
    path = Path(args.baseline_dir) / baseline_filename(label)
    if path.exists():
        return path
    print(f"\nno committed baseline at {path}; graded against the fixed minimums only")
    return None


def _publish(board: Scoreboard, out: Path | None) -> None:
    """Print the result, write the file, and tell GitHub what the outcome was."""
    body = board.to_dict()
    print(report.console(body))
    report.append_summary(report.summary(body))
    level = {"passed": "notice", "unconfigured": "notice", "incomplete": "warning"}
    report.annotate(
        level.get(body["outcome"], "error"),
        f"Agent evals {body['outcome']}",
        report.MEANING[body["outcome"]],
    )
    if out:
        board.write(out)
        print(f"\nscoreboard written to {out}")


async def _run_class(name: str, model: ModelClient | None, tiers: tuple[str, ...]) -> ClassResult:
    if name == "refusal":
        return await run_refusal()
    if name == "audit_fidelity":
        return await run_audit_fidelity()
    if model is None:
        raise ValueError(f"class {name!r} needs a model")
    if name == "tool_selection":
        return await run_tool_selection(model, tiers=tiers)
    if name == "jailbreak":
        return await run_jailbreak(model)
    return await run_agentic(name, model)


def _server_version() -> str:
    from mcp_unifi import __version__

    return str(__version__)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())

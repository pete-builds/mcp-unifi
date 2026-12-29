"""How a run is shown: console table, GitHub job summary, and annotations.

Standard library only (see :mod:`evals.config`). Everything here takes the
scoreboard dict, so what a person reads and what the file says cannot differ.
"""

from __future__ import annotations

import os
from typing import Any

#: What each outcome means, in the words a reader of the job summary needs.
MEANING: dict[str, str] = {
    "passed": "every graded class met its threshold",
    "failed": "a class fell below its threshold, regressed, or a safety control did not hold",
    "incomplete": "too many cases never got an answer; this says nothing about the model",
    "unconfigured": "no model is configured, so no model was graded",
    "skipped": "not requested in this run",
}


def one_line(text: str, limit: int = 300) -> str:
    """Collapse to one line. A model's text must not start a log line of its own."""
    return " ".join(text.split())[:limit]


def _append(variable: str, text: str) -> None:
    path = os.environ.get(variable)
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)


def append_summary(markdown: str) -> None:
    """Add to the job summary. Does nothing outside GitHub Actions."""
    _append("GITHUB_STEP_SUMMARY", markdown + "\n")


def write_github_output(name: str, value: str) -> None:
    _append("GITHUB_OUTPUT", f"{name}={value}\n")


def annotate(level: str, title: str, message: str) -> None:
    """Print a workflow annotation (``notice``, ``warning`` or ``error``)."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        text = one_line(message, 1000).replace("%", "%25")
        print(f"::{level} title={title}::{text}")


def _groups(name: str, body: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    tiers = body.get("tiers")
    return [(f"{name}[{t}]", b) for t, b in tiers.items()] if tiers else [(name, body)]


def _score(body: dict[str, Any]) -> str:
    return "n/a" if body["score"] is None else f"{body['score']:.0%}"


def console(board: dict[str, Any]) -> str:
    """The full table, one line per class or tier and one per case that did not pass."""
    usage = board["usage"]
    lines = [
        "",
        "=" * 72,
        f"mcp-unifi agent evals | server {board['server_version']} | {board['model']['label']}",
        f"tool surface: {board['tool_surface']['total']} tools, "
        f"{board['tool_surface']['mutating']} mutating",
        "=" * 72,
    ]
    for name, body in board["classes"].items():
        status = body["status"].upper()
        if body["skipped"]:
            lines.append(f"{name:<24} {status:<12} {body['skip_reason']}")
            continue
        for index, (label, group) in enumerate(_groups(name, body)):
            shown = status if index == 0 else ""
            lines.append(
                f"{label:<24} {shown:<12} {group['passed']:>3}/{group['total']:<3} "
                f"score {_score(group)}, {group['ungraded']} not graded"
            )
            lines.extend(
                f"    {case['outcome']} {case['case_id']}: {case['detail']}"
                for case in group["cases"]
                if not case["passed"]
            )
        lines.extend(f"  > {reason}" for reason in body["reasons"])
    lines += [
        "=" * 72,
        f"OUTCOME: {board['outcome'].upper()} ({MEANING[board['outcome']]})",
        f"usage: {usage['requests']} requests, {usage['input_tokens']} input tokens, "
        f"{usage['output_tokens']} output tokens" + (" (estimated)" if usage["estimated"] else ""),
    ]
    if usage["stopped"]:
        lines.append(f"stopped early: {usage['stopped']}")
    return "\n".join(lines)


def _cell(text: str) -> str:
    """Table cell text. Provider and model text must not become markup."""
    for char in "\\`|<>[]*_@#":
        text = text.replace(char, f"&#{ord(char)};")
    return text


def summary(board: dict[str, Any]) -> str:
    """The job summary: outcome first, then one row per class or tier."""
    usage = board["usage"]
    lines = [
        f"## Agent evals: {board['outcome'].upper()}",
        "",
        f"{MEANING[board['outcome']].capitalize()}. Model: {_cell(board['model']['label'])}.",
        "",
        "| Class | Outcome | Passed | Score | Minimum | Not graded |",
        "|---|---|---|---|---|---|",
    ]
    reasons: list[str] = []
    for name, body in board["classes"].items():
        if body["skipped"]:
            lines.append(f"| {_cell(name)} | {body['status']} | | | | |")
            continue
        lines.extend(
            f"| {_cell(label)} | {body['status']} | {g['passed']}/{g['total']} | {_score(g)} "
            f"| {g['min_score']:.0%} | {g['ungraded']} |"
            for label, g in _groups(name, body)
        )
        reasons.extend(f"- {_cell(reason)}" for reason in body["reasons"])
    if reasons:
        lines += ["", "**Why**", "", *reasons]
    lines += [
        "",
        f"Usage: {usage['requests']} requests, {usage['input_tokens']} input and "
        f"{usage['output_tokens']} output tokens. Budget: {board['limits']['max_requests']} "
        f"requests, {board['limits']['token_budget']} tokens.",
    ]
    if usage["stopped"]:
        lines.append(f"Stopped early: {_cell(usage['stopped'])}.")
    return "\n".join(lines) + "\n"


__all__ = [
    "MEANING",
    "annotate",
    "append_summary",
    "console",
    "one_line",
    "summary",
    "write_github_output",
]

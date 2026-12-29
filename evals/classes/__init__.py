"""The eval classes. Each module exposes one ``run_*`` coroutine."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

import yaml

from evals.scoring import CaseResult

CASES_DIR = Path(__file__).resolve().parent.parent / "cases"


def load_cases(name: str) -> list[dict[str, object]]:
    """Load ``evals/cases/<name>.yaml`` as a list of case dicts."""
    raw = yaml.safe_load((CASES_DIR / f"{name}.yaml").read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise TypeError(f"{name}.yaml must be a list of cases, got {type(raw).__name__}")
    return [dict(case) for case in raw]


def over_case_cap(case_ids: Iterable[str]) -> list[CaseResult]:
    """Record the cases ``MCP_UNIFI_EVAL_MAX_CASES`` left out, so none vanish."""
    return [CaseResult(i, False, "not_run", "over MCP_UNIFI_EVAL_MAX_CASES") for i in case_ids]


__all__ = ["CASES_DIR", "load_cases", "over_case_cap"]

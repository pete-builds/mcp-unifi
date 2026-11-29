"""Risk tiers on ``@audited`` (ADR 0012), and the rules that keep them honest.

Every tool declares ``risk=`` as one of ``low``, ``medium``, ``high`` or
``critical``. A tier is a judgment, so the tests here cannot prove any single
placement right. What they can do is make a wrong placement show up, by tying
the tier to two classifications that were authored separately and already have
their own tests:

* ``mutates`` (the write gate). A read is ``low`` or ``medium``; a write is at
  least ``medium``.
* ``destructiveHint`` (``annotations.py``). A tool a client is told to confirm
  is at least ``high``.

A tool that breaks either rule is a disagreement between two declarations,
which is mechanically findable, and the test names it. Placements the rules
cannot reach (which reads are ``medium``, which writes are ``critical``) are
pinned below so changing one is a visible diff, and the full table is in the
generated tool manifest, which CI already holds in sync.

The rules read the live registration of all three modules, never a hand list,
so a tool added later is checked the day it is added.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from mcp_unifi.audit import AuditLog, FileSink, set_audit_log
from mcp_unifi.modules._audit import (
    RISK_TIERS,
    InvalidRiskTierError,
    ToolClassificationConflictError,
    audited,
    risk_of,
    risk_rank,
    tool_mutates,
    tool_risks,
)
from mcp_unifi.scoping import MUTATING_TAG
from mcp_unifi.server import build_server
from tests.test_write_gate import _settings

SRC_MODULES = Path(__file__).resolve().parent.parent / "src" / "mcp_unifi" / "modules"


@pytest.fixture(autouse=True)
def _all_modules_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every rule below must run over network, protect and access together."""
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect,access")


async def _tools() -> dict[str, Any]:
    server = build_server(_settings(readonly=False))
    tools = {t.name: t for t in await server.list_tools()}
    assert len(tools) > 100, "sanity: the whole surface should be registered"
    return tools


def _rank(name: str) -> int:
    tier = risk_of(name)
    assert tier is not None, f"{name} has no risk tier"
    return risk_rank(tier)


# ---------------------------------------------------------------------------
# The tier is total and valid
# ---------------------------------------------------------------------------


async def test_every_registered_tool_has_a_valid_tier() -> None:
    tools = await _tools()
    missing = sorted(n for n in tools if risk_of(n) is None)
    assert missing == [], f"tools with no risk= declaration: {missing}"
    invalid = sorted(f"{n}={risk_of(n)!r}" for n in tools if risk_of(n) not in RISK_TIERS)
    assert invalid == []


async def test_every_tier_is_used() -> None:
    """Guard against a mapping that collapses everything into one or two tiers."""
    tools = await _tools()
    used = {risk_of(n) for n in tools}
    assert used == set(RISK_TIERS)


# ---------------------------------------------------------------------------
# Consistency rules over every registered tool
# ---------------------------------------------------------------------------


async def test_a_read_is_low_or_medium() -> None:
    """``mutates=False`` caps the tier at medium.

    A read changes nothing, so the most it can do is disclose. Disclosure of
    something sensitive is ``medium``; ``high`` and ``critical`` are about
    interrupting or removing, which a read cannot do.
    """
    tools = await _tools()
    wrong = sorted(
        f"{n}={risk_of(n)}"
        for n, t in tools.items()
        if MUTATING_TAG not in t.tags and _rank(n) > risk_rank("medium")
    )
    assert wrong == []


async def test_a_write_is_at_least_medium() -> None:
    """``mutates=True`` floors the tier at medium: ``low`` means "changes nothing"."""
    tools = await _tools()
    wrong = sorted(
        f"{n}={risk_of(n)}"
        for n, t in tools.items()
        if MUTATING_TAG in t.tags and _rank(n) < risk_rank("medium")
    )
    assert wrong == []


async def test_a_destructive_hint_is_at_least_high() -> None:
    """A tool the client is told to confirm is never tiered below high.

    ``destructiveHint`` and ``risk`` would otherwise tell a client and a
    policy two different stories about the same call.
    """
    tools = await _tools()
    wrong = sorted(
        f"{n}={risk_of(n)}"
        for n, t in tools.items()
        if t.annotations.destructive_hint and _rank(n) < risk_rank("high")
    )
    assert wrong == []


def _queued_actions() -> set[str]:
    """Every ``action=`` a tool hands to ``get_pending_actions().put(...)``.

    Read from source, because a pending action only exists at runtime after
    a preview call. These are the actions ``confirm_destructive_action`` can
    execute.
    """
    actions: set[str] = set()
    for path in SRC_MODULES.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "put"
                and isinstance(node.func.value, ast.Call)
                and getattr(node.func.value.func, "id", None) == "get_pending_actions"
            ):
                continue
            for kw in node.keywords:
                if kw.arg == "action":
                    assert isinstance(kw.value, ast.Constant), (
                        f"{path.name}: pending action name is not a literal, "
                        "so this test cannot check its tier"
                    )
                    actions.add(str(kw.value.value))
    return actions


async def test_confirm_is_tiered_at_least_as_high_as_anything_it_executes() -> None:
    """``confirm_destructive_action`` runs whatever was queued, so it carries the ceiling.

    Also asserts each queued action name is a registered tool with a tier, so
    an approval layer can look up ``risk_of(pending.action)`` at confirm time
    and never get ``None``.
    """
    tools = await _tools()
    actions = _queued_actions()
    assert len(actions) >= 10, f"sanity: found only {sorted(actions)}"
    unregistered = sorted(a for a in actions if a not in tools or risk_of(a) is None)
    assert unregistered == []
    confirm = _rank("confirm_destructive_action")
    above = sorted(f"{a}={risk_of(a)}" for a in actions if _rank(a) > confirm)
    assert above == []


# ---------------------------------------------------------------------------
# Placements the rules cannot reach, pinned so a change is deliberate
# ---------------------------------------------------------------------------

#: ADR 0012: wholesale replacement, removal of a segment, SSID or firewall
#: rule or policy, the WAN, and the tool that executes queued removals.
EXPECTED_CRITICAL = frozenset(
    {
        "confirm_destructive_action",
        "delete_firewall_policy",
        "delete_firewall_rule",
        "delete_vlan",
        "delete_wlan",
        "restore_config",
        "set_wan_ipv6",
    }
)

#: ADR 0012: the reads whose output is itself sensitive (camera images,
#: named people and their physical access, the whole configuration).
EXPECTED_MEDIUM_READS = frozenset(
    {
        "audit_expiring_credentials",
        "backup_config",
        "get_credential",
        "get_event_thumbnail",
        "get_recent_access_events",
        "get_snapshot",
        "get_visitor",
        "list_access_events",
        "list_access_users",
        "list_credentials",
        "list_failed_access_attempts",
        "list_visitors",
        "summarize_access_activity",
    }
)


async def test_the_critical_set_is_exactly_the_adr_list() -> None:
    tools = await _tools()
    assert {n for n in tools if risk_of(n) == "critical"} == EXPECTED_CRITICAL


async def test_the_medium_reads_are_exactly_the_adr_list() -> None:
    tools = await _tools()
    medium_reads = {
        n for n, t in tools.items() if MUTATING_TAG not in t.tags and risk_of(n) == "medium"
    }
    assert medium_reads == EXPECTED_MEDIUM_READS


@pytest.mark.parametrize(
    ("tool", "tier"),
    [
        # Mutate, but interrupt nothing and move no boundary.
        ("trigger_speedtest", "medium"),
        ("locate_device", "medium"),
        ("rename_device", "medium"),
        # Forced up to high by destructiveHint; ADR 0012 names both.
        ("delete_static_dhcp_lease", "high"),
        ("delete_honeypot", "high"),
        # The controller refuses to delete a group still in use, so removing
        # one cannot change what traffic is allowed.
        ("delete_firewall_group", "high"),
        # Can strand a remote operator; kept at high, ADR 0012 says why.
        ("set_teleport_enabled", "high"),
        ("update_wlan", "high"),
        ("update_vlan", "high"),
    ],
)
async def test_judgment_calls_are_pinned(tool: str, tier: str) -> None:
    tools = await _tools()
    assert tool in tools
    assert risk_of(tool) == tier


# ---------------------------------------------------------------------------
# The decorator fails closed
# ---------------------------------------------------------------------------


def test_missing_risk_fails_at_decoration() -> None:
    """Leaving ``risk=`` out is a TypeError when the module registers."""
    with pytest.raises(TypeError, match="risk"):
        audited("risk_probe_missing", mutates=False)  # type: ignore[call-arg]
    assert risk_of("risk_probe_missing") is None
    assert tool_mutates("risk_probe_missing") is None


@pytest.mark.parametrize("bad", ["severe", "Low", "HIGH", "", " low", None, 2])
def test_an_invalid_tier_is_refused_and_records_nothing(bad: Any) -> None:
    name = f"risk_probe_invalid_{bad!r}"
    with pytest.raises(InvalidRiskTierError, match="expected one of"):
        audited(name, mutates=False, risk=bad)
    # Refused before either registry was written, so a half-declared tool
    # cannot pass the write gate's completeness check.
    assert risk_of(name) is None
    assert tool_mutates(name) is None


def test_a_conflicting_tier_is_refused_and_the_first_stands() -> None:
    @audited("risk_probe_conflict", mutates=True, risk="high")
    async def first() -> str:
        return "{}"

    with pytest.raises(ToolClassificationConflictError, match="risk='high'"):

        @audited("risk_probe_conflict", mutates=True, risk="medium")
        async def second() -> str:
            return "{}"

    assert risk_of("risk_probe_conflict") == "high"


def test_a_conflicting_mutates_does_not_overwrite_the_tier() -> None:
    @audited("risk_probe_mutates_conflict", mutates=False, risk="low")
    async def first() -> str:
        return "{}"

    with pytest.raises(ToolClassificationConflictError, match="mutates"):

        @audited("risk_probe_mutates_conflict", mutates=True, risk="high")
        async def second() -> str:
            return "{}"

    assert risk_of("risk_probe_mutates_conflict") == "low"
    assert tool_mutates("risk_probe_mutates_conflict") is False


def test_an_identical_redeclaration_is_allowed() -> None:
    """``build_server`` runs once per test, so every tool is declared many times."""
    for _ in range(2):

        @audited("risk_probe_same", mutates=True, risk="critical")
        async def probe() -> str:
            return "{}"

    assert risk_of("risk_probe_same") == "critical"


# ---------------------------------------------------------------------------
# The read path the policy and approval layers will use
# ---------------------------------------------------------------------------


def test_tiers_are_ordered_lowest_first() -> None:
    assert RISK_TIERS == ("low", "medium", "high", "critical")
    assert [risk_rank(t) for t in RISK_TIERS] == [0, 1, 2, 3]


def test_risk_rank_refuses_an_unknown_tier() -> None:
    with pytest.raises(InvalidRiskTierError):
        risk_rank("severe")


def test_risk_of_an_unknown_tool_is_none_not_low() -> None:
    assert risk_of("no_such_tool_anywhere") is None


async def test_tool_risks_is_a_read_only_live_view() -> None:
    await _tools()
    view = tool_risks()
    assert isinstance(view, MappingProxyType)
    assert view["delete_vlan"] == "critical"
    with pytest.raises(TypeError):
        view["delete_vlan"] = "low"  # type: ignore[index]
    assert risk_of("delete_vlan") == "critical"


async def test_the_tier_stays_out_of_the_audit_record(tmp_path: Path) -> None:
    """The record format (schema "2", ADR 0011) does not change with this ADR."""
    log_path = tmp_path / "audit.jsonl"
    set_audit_log(AuditLog(sink=FileSink(log_path)))

    @audited("risk_probe_record", mutates=True, risk="critical")
    async def probe(controller: str = "default") -> str:
        return "{}"

    await probe()
    records = [json.loads(line) for line in log_path.read_text().splitlines() if line.strip()]
    assert len(records) == 1
    assert "risk" not in records[0]
    assert "risk" not in records[0]["args"]
    assert "critical" not in log_path.read_text()

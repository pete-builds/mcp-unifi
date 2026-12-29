"""A released tool's interface may grow. It may not shrink without a deliberate, visible step."""

from __future__ import annotations

import copy
import importlib.util
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "tool_interface.py"
_spec = importlib.util.spec_from_file_location("_tool_interface", SCRIPT)
assert _spec is not None and _spec.loader is not None
tool_interface = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool_interface)


def _load(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def test_no_released_tool_lost_anything_a_client_uses() -> None:
    current = tool_interface.interface(_load(tool_interface.MANIFEST))
    broken = tool_interface.breaking_changes(_load(tool_interface.SNAPSHOT), current)
    assert not broken, (
        "These changes break a client written for the last release:\n  "
        + "\n  ".join(broken)
        + "\nKeep the old form working. A planned break needs a major version."
    )


def test_the_snapshot_belongs_to_this_release_line() -> None:
    """Without a refresh, tools added since the snapshot have no protection."""
    saved = _load(tool_interface.SNAPSHOT)["version"]
    current = tool_interface.interface(_load(tool_interface.MANIFEST))["version"]
    assert saved.split(".")[:2] == current.split(".")[:2], (
        f"The snapshot is from {saved} and this is {current}. "
        "Run: python scripts/tool_interface.py --write"
    )


BASE: dict[str, Any] = {
    "tools": {
        "t": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "maxLength": 32},
                "mode": {"type": "string", "enum": ["a", "b"], "default": "a"},
                "vlan": {"anyOf": [{"type": "integer", "minimum": 2}, {"type": "null"}]},
                "tags": {"type": "array", "items": {"type": "string"}, "default": []},
                "title": {"type": "string", "default": ""},
            },
            "required": ["name"],
        }
    }
}


def _changed(edit: Callable[[dict[str, Any]], Any]) -> list[str]:
    new = copy.deepcopy(BASE)
    edit(new["tools"])
    result: list[str] = tool_interface.breaking_changes(BASE, new)
    return result


@pytest.mark.parametrize(
    ("edit", "expected"),
    [
        (lambda t: t.pop("t"), "tool removed"),
        (lambda t: t["t"]["properties"].pop("mode"), "parameter removed"),
        (lambda t: t["t"]["required"].append("mode"), "now required"),
        (lambda t: t["t"]["properties"].update(extra={"type": "string"})
            or t["t"]["required"].append("extra"), "t.extra: now required"),
        (lambda t: t["t"]["properties"]["mode"].update(default="b"), "default changed"),
        (lambda t: t["t"]["properties"]["mode"].update(enum=["a"]), "accepted values narrowed"),
        (lambda t: t["t"]["properties"]["title"].update(enum=["x"]), "accepted values narrowed"),
        (lambda t: t["t"]["properties"]["name"].update(maxLength=16), "maxLength tightened"),
        (lambda t: t["t"]["properties"]["name"].update(minLength=1), "minLength tightened"),
        (lambda t: t["t"]["properties"]["name"].update(type="integer"), "no longer accepts string"),
        (lambda t: t["t"]["properties"]["name"].update(pattern="^x"), "pattern changed"),
        (lambda t: t["t"]["properties"]["vlan"]["anyOf"].pop(), "no longer accepts null"),
        (lambda t: t["t"]["properties"]["vlan"]["anyOf"][0].update(minimum=3), "minimum tightened"),
        (lambda t: t["t"]["properties"]["tags"].update(items={"type": "integer"}), "items changed"),
        (lambda t: t["t"].update({"$defs": {"X": {}}}), "shared definition changed"),
    ],
)  # fmt: skip
def test_each_kind_of_break_is_reported(edit: Callable[[Any], Any], expected: str) -> None:
    broken = _changed(edit)
    assert any(expected in line for line in broken), broken


@pytest.mark.parametrize(
    "edit",
    [
        lambda t: t.update(new_tool={"type": "object", "properties": {}}),
        lambda t: t["t"]["properties"].update(extra={"type": "string", "default": ""}),
        lambda t: t["t"]["required"].clear(),
        lambda t: (t["t"]["required"].clear(), t["t"]["properties"]["name"].update(default="x")),
        lambda t: t["t"]["properties"]["vlan"]["anyOf"][0].update(type="number"),
        lambda t: t["t"]["properties"]["mode"].update(enum=["a", "b", "c"]),
        lambda t: t["t"]["properties"]["name"].update(maxLength=64),
        lambda t: t["t"]["properties"]["name"].pop("maxLength"),
        lambda t: t["t"]["properties"]["vlan"]["anyOf"][0].update(minimum=1),
        lambda t: t["t"]["properties"].update(
            title={"anyOf": [{"type": "string"}, {"type": "null"}], "default": ""}
        ),
    ],
)
def test_growth_is_allowed(edit: Callable[[Any], Any]) -> None:
    assert _changed(edit) == []


def test_prose_is_ignored_but_a_parameter_called_title_is_not() -> None:
    schema = copy.deepcopy(BASE["tools"]["t"])
    schema["description"] = "prose"
    schema["properties"]["name"]["description"] = "prose"
    seen = tool_interface.interface({"tools": [{"name": "t", "input_schema": schema}]})
    assert seen["tools"] == BASE["tools"]


def test_dropping_a_rule_is_growth_and_adding_one_is_not() -> None:
    ruled = copy.deepcopy(BASE)
    ruled["tools"]["t"]["properties"]["name"]["pattern"] = "^x"
    assert tool_interface.breaking_changes(ruled, BASE) == []
    assert tool_interface.breaking_changes(BASE, ruled) == ["t.name: pattern changed"]


def test_a_refresh_refuses_to_hide_a_break(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    saved = _load(tool_interface.SNAPSHOT)
    saved["tools"]["a_tool_that_was_dropped"] = {"type": "object", "properties": {}}
    snapshot = tmp_path / "interface.json"
    snapshot.write_text(json.dumps(saved), encoding="utf-8")
    monkeypatch.setattr(tool_interface, "SNAPSHOT", snapshot)
    monkeypatch.setattr(tool_interface, "ROOT", tmp_path)
    release = "0.99.0"
    monkeypatch.setattr(tool_interface, "interface", lambda _: {"version": release, "tools": {}})

    assert tool_interface.main(["--write"]) == 1
    assert "a_tool_that_was_dropped: tool removed" in capsys.readouterr().out
    assert tool_interface.main(["--write", "--accept-breaking"]) == 1
    assert "needs a new major version" in capsys.readouterr().out
    assert _load(snapshot) == saved
    release = "1.0.0"
    assert tool_interface.main(["--write", "--accept-breaking"]) == 0
    assert _load(snapshot)["version"] == "1.0.0"

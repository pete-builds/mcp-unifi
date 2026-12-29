"""Guards for the GitHub issue forms.

Most bugs in this project came from one console or one firmware returning a
different shape, and the bug form did not ask for either in a usable way: it
pointed at a tool whose answer holds no model or version. GitHub also drops a
label that does not exist without saying so. These are static checks.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

TEMPLATES = Path(__file__).resolve().parent.parent / ".github" / "ISSUE_TEMPLATE"
FORMS = sorted(p for p in TEMPLATES.glob("*.yml") if p.name != "config.yml")
REPORTS = ("bug_report.yml", "compatibility_report.yml")

# The labels the repository has. GitHub ignores any other name silently.
REPOSITORY_LABELS = {
    "bug",
    "documentation",
    "enhancement",
    "good first issue",
    "help wanted",
    "question",
}


def _load(name: str) -> dict[str, Any]:
    form = yaml.safe_load((TEMPLATES / name).read_text(encoding="utf-8"))
    assert isinstance(form, dict)
    return form


@pytest.mark.parametrize("path", FORMS, ids=lambda p: p.name)
def test_form_is_valid_and_uses_real_labels(path: Path) -> None:
    form = _load(path.name)
    assert form["name"] and form["description"] and form["body"]
    assert set(form["labels"]) <= REPOSITORY_LABELS
    ids = [field["id"] for field in form["body"] if "id" in field]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("name", REPORTS)
def test_report_asks_for_what_bugs_depend_on(name: str) -> None:
    fields = {f["id"]: f for f in _load(name)["body"] if "id" in f}
    for wanted in ("console", "unifi_os", "network_version", "version", "client"):
        assert wanted in fields, f"{name} does not ask for {wanted}"
    for required in ("console", "network_version", "version", "client"):
        assert fields[required]["validations"]["required"] is True
    assert "get_system_info" in fields["network_version"]["attributes"]["description"]


@pytest.mark.parametrize("name", REPORTS)
def test_report_says_what_to_redact(name: str) -> None:
    intro = _load(name)["body"][0]["attributes"]["value"].lower()
    for item in (
        "api keys",
        "tokens",
        "passphrases",
        "public ip",
        "mac addresses",
        "serial numbers",
        "ssids",
        "email addresses",
    ):
        assert item in intro, f"{name} does not tell people to redact {item}"

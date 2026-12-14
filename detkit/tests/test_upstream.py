from __future__ import annotations

import json
from pathlib import Path

from detkit.rules import Rule
from detkit.upstream import build_markdown, compare_rules, write_report


def _rule(rel: str, rule_id: str, date: str | None = "2026-01-01") -> Rule:
    data = {
        "id": rule_id,
        "title": rule_id,
        "date": date,
    }
    if date is None:
        data.pop("date")
    return Rule(path=Path(rel), rel_path=rel, data=data)


def test_compare_rules_classifies_drift() -> None:
    local = [
        _rule("a.yml", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "2026-01-01"),
        _rule("b.yml", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "2026-03-01"),
        _rule("c.yml", "cccccccc-cccc-4ccc-8ccc-cccccccccccc", "2026-02-01"),
        _rule("d.yml", "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "2026-01-01"),
        _rule("e.yml", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", None),
    ]
    upstream = [
        Rule(
            path=Path("up/a.yml"),
            rel_path="windows/a.yml",
            data={
                "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "title": "A",
                "modified": "2026-02-01",
            },
        ),
        _rule("b.yml", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "2026-02-01"),
        _rule("c.yml", "cccccccc-cccc-4ccc-8ccc-cccccccccccc", "2026-02-01"),
        _rule("e.yml", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", "2026-01-01"),
        _rule("f.yml", "ffffffff-ffff-4fff-8fff-ffffffffffff", "2026-01-01"),
    ]
    report = compare_rules(local, upstream)
    summary = report["summary"]
    assert summary["updates_available"] == 1
    assert summary["updates_available"] == len(report["updates_available"])
    assert report["updates_available"][0]["id"] == "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    assert summary["local_newer"] == 1
    assert summary["up_to_date"] == 1
    assert summary["local_only"] == 1
    assert summary["unknown_dates"] == 1
    assert summary["upstream_rules"] == 5

    markdown = build_markdown(report)
    assert "## Updates available" in markdown
    assert "Updates available" in markdown
    assert "https://github.com/SigmaHQ/sigma/tree/master/windows/a.yml" in markdown
    assert "Local only" in markdown


def test_compare_reports_no_updates() -> None:
    local = [_rule("a.yml", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")]
    upstream = [_rule("a.yml", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")]
    report = compare_rules(local, upstream)
    assert report["summary"]["updates_available"] == 0
    assert "No upstream updates were detected" in build_markdown(report)


def test_write_report(repo) -> None:
    report = compare_rules(
        [_rule("a.yml", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")],
        [_rule("a.yml", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")],
    )
    outputs = write_report(report, repo.root / "out")
    assert outputs["markdown"].is_file()
    assert outputs["json"].is_file()
    data = json.loads(outputs["json"].read_text(encoding="utf-8"))
    assert data["summary"]["up_to_date"] == 1
    assert "# SigmaHQ upstream drift" in outputs["markdown"].read_text(encoding="utf-8")

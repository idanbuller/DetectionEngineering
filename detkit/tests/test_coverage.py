from __future__ import annotations

import json
from pathlib import Path

from detkit.coverage import (
    build_markdown,
    build_navigator_layer,
    collect_coverage,
    write_coverage,
)
from detkit.rules import Rule


def _rule(rel: str, title: str, tags: list[str], level: str = "high") -> Rule:
    return Rule(
        path=Path(rel),
        rel_path=rel,
        data={
            "id": "11111111-1111-4111-8111-111111111111",
            "title": title,
            "level": level,
            "status": "test",
            "tags": tags,
        },
    )


def test_collect_coverage() -> None:
    rules = [
        _rule(
            "windows/a.yml",
            "Rule A",
            ["attack.execution", "attack.t1059.001", "attack.t1059"],
        ),
        _rule(
            "windows/b.yml",
            "Rule B",
            ["attack.execution", "attack.t1059.001"],
            level="critical",
        ),
        _rule("linux/c.yml", "Rule C", ["attack.impact", "attack.t1490"], level="medium"),
    ]
    coverage = collect_coverage(rules)
    assert coverage["summary"]["rules"] == 3
    assert coverage["summary"]["techniques"] == 3
    assert coverage["summary"]["by_level"]["critical"] == 1
    t1059 = next(item for item in coverage["techniques"] if item["id"] == "T1059.001")
    assert t1059["highest_level"] == "critical"
    assert t1059["rule_titles"] == ["Rule A", "Rule B"]
    assert t1059["tactics"] == ["execution"]


def test_navigator_layer_has_entries_per_tactic() -> None:
    rules = [_rule("a.yml", "Rule A", ["attack.execution", "attack.t1059.001"])]
    coverage = collect_coverage(rules)
    layer = build_navigator_layer(coverage)
    assert layer["domain"] == "enterprise-attack"
    technique = layer["techniques"][0]
    assert technique["techniqueID"] == "T1059.001"
    assert technique["tactic"] == "execution"
    assert "not validated" in technique["comment"]
    assert layer["techniques"][0]["score"] == 1


def test_markdown_contains_target_table() -> None:
    rules = [_rule("a.yml", "Rule A", ["attack.execution", "attack.t1059.001"])]
    coverage = collect_coverage(rules)
    markdown = build_markdown(
        coverage,
        {
            "splunk": {
                "counts": {"compiled": 1, "excluded": 0, "failed": 0},
                "artifacts": ["a.conf"],
            }
        },
    )
    assert "Rule-presence coverage" in markdown
    assert "T1059.001" in markdown
    assert "| splunk | 1 | 0 | 0 | a.conf |" in markdown


def test_write_coverage_files(repo) -> None:
    rules = [_rule("a.yml", "Rule A", ["attack.execution", "attack.t1059.001"])]
    outputs = write_coverage(
        repo.load(),
        collect_coverage(rules),
        targets={
            "splunk": {"counts": {"compiled": 1, "excluded": 0, "failed": 0}, "artifacts": []}
        },
        out_dir=repo.root / "out",
    )
    layer = json.loads(outputs["layer_path"].read_text(encoding="utf-8"))
    data = json.loads(outputs["data_path"].read_text(encoding="utf-8"))
    markdown = outputs["markdown_path"].read_text(encoding="utf-8")
    assert layer["techniques"][0]["techniqueID"] == "T1059.001"
    assert data["targets"]["splunk"]["counts"]["compiled"] == 1
    assert "# Detection coverage" in markdown

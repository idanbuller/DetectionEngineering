from __future__ import annotations

import json

from conftest import RULE_ID, RULE_REL
from detops.compiler import (
    compile_repository,
    compile_target,
    render_elastic_rules,
    render_savedsearches,
)
from detops.rules import load_rules

COMPILED_ENTRY = {
    "status": "compiled",
    "id": RULE_ID,
    "title": "Test Encoded PowerShell",
    "description": "Detects a test command.",
    "level": "high",
    "query": "search index=test CommandLine=* -enc *",
    "tags": ["attack.execution", "attack.t1059.001"],
    "author": "detops tests",
    "falsepositives": ["None"],
    "references": ["https://example.invalid/test"],
}


def test_render_savedsearches() -> None:
    from detops.config import TargetConfig

    target = TargetConfig(
        name="splunk",
        backend="splunk",
        pipelines=(),
        artifact="splunk_savedsearches",
        enabled=False,
        schedule={"cron": "0 * * * *"},
    )
    excluded = {"status": "excluded", "id": "excluded-id"}
    rendered = render_savedsearches([COMPILED_ENTRY, excluded], target)
    assert f"[detops_{RULE_ID}]" in rendered
    assert "search = search index=test CommandLine=* -enc *" in rendered
    assert "disabled = 1" in rendered
    assert "cron_schedule = 0 * * * *" in rendered
    assert "excluded-id" not in rendered


def test_render_elastic_ndjson() -> None:
    from detops.config import TargetConfig

    target = TargetConfig(
        name="elastic",
        backend="eql",
        pipelines=(),
        artifact="elastic_siem_ndjson",
        index_patterns=("logs-*",),
        enabled=True,
    )
    entries = [
        {**COMPILED_ENTRY, "level": "critical"},
        {"status": "excluded", "id": "excluded-id"},
    ]
    rendered = render_elastic_rules(entries, target)
    lines = rendered.strip().splitlines()
    assert len(lines) == 1
    rule = json.loads(lines[0])
    assert rule["rule_id"] == RULE_ID
    assert rule["type"] == "eql"
    assert rule["language"] == "eql"
    assert rule["severity"] == "critical"
    assert rule["risk_score"] == 99
    assert rule["index"] == ["logs-*"]
    assert rule["enabled"] is True
    assert rule["query"] == COMPILED_ENTRY["query"]
    assert rule["threat"] == []


def test_compile_target_writes_queries_and_artifacts(repo, monkeypatch) -> None:
    calls: list[str] = []

    def fake_convert(rule_path, target, *, binary, root):
        calls.append(f"{target.name}:{rule_path.name}:{binary}")
        return f"index=test ({target.name} query for {rule_path.stem})"

    monkeypatch.setattr("detops.compiler.convert_rule", fake_convert)
    monkeypatch.setattr("detops.compiler.target_sigma_binary", lambda target, env: "fake-sigma")
    config = repo.load()
    rules, errors = load_rules(config.rules_dir)
    assert errors == []
    target = config.targets["splunk"]

    target_manifest = compile_target(config, rules, target, env={})
    assert target_manifest["counts"] == {"compiled": 1, "excluded": 0, "failed": 0}
    savedsearches = (config.build_dir / "compile/splunk/savedsearches.conf").read_text(
        encoding="utf-8"
    )
    assert "splunk query for test_rule" in savedsearches
    query_file = config.build_dir / "compile/splunk/queries" / f"{RULE_ID}.spl"
    assert query_file.read_text(encoding="utf-8").strip() == (
        "index=test (splunk query for test_rule)"
    )
    assert calls == ["splunk:test_rule.yml:fake-sigma"]
    assert target_manifest["artifacts"] == ["compile/splunk/savedsearches.conf"]


def test_compile_target_respects_exclusion(repo, monkeypatch) -> None:
    def fake_convert(rule_path, target, *, binary, root):
        return "should not be called"

    monkeypatch.setattr("detops.compiler.convert_rule", fake_convert)
    monkeypatch.setattr("detops.compiler.target_sigma_binary", lambda target, env: "fake-sigma")
    repo.write_config(
        targets={
            "splunk": {
                "backend": "splunk",
                "pipelines": [],
                "artifact": "splunk_savedsearches",
                "exclude": [{"rule": RULE_REL, "reason": "needs local mapping"}],
            }
        }
    )
    config = repo.load()
    rules, _ = load_rules(config.rules_dir)
    target_manifest = compile_target(config, rules, config.targets["splunk"], env={})
    assert target_manifest["counts"] == {"compiled": 0, "excluded": 1, "failed": 0}
    assert target_manifest["rules"][0]["excluded_reason"] == "needs local mapping"
    assert target_manifest["artifacts"] == []


def test_missing_compatibility_environment_is_a_target_error(repo) -> None:
    repo.write_config(
        targets={
            "microsoft_defender": {
                "backend": "kusto",
                "pipelines": [],
                "artifact": "query_files",
                "sigma_bin_env": "DETOPS_TEST_SIGMA",
            }
        }
    )
    config = repo.load()
    rules, _ = load_rules(config.rules_dir)
    target_manifest = compile_target(config, rules, config.targets["microsoft_defender"], env={})
    assert target_manifest["counts"] == {"compiled": 0, "excluded": 0, "failed": 1}
    assert "DETOPS_TEST_SIGMA" in target_manifest["error"]
    assert target_manifest["rules"][0]["status"] == "error"


def test_compile_repository_writes_unified_manifest(repo, monkeypatch) -> None:
    def fake_convert(rule_path, target, *, binary, root):
        return "index=test | head 1"

    monkeypatch.setattr("detops.compiler.convert_rule", fake_convert)
    monkeypatch.setattr("detops.compiler.target_sigma_binary", lambda target, env: "fake-sigma")
    config = repo.load()
    result = compile_repository(config, env={})
    assert result.ok
    assert result.manifest_path.is_file()
    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert manifest["rules"][0]["id"] == RULE_ID
    assert manifest["targets"]["splunk"]["counts"]["compiled"] == 1
    assert manifest["targets"]["splunk"]["rules"][0]["query"] == "index=test | head 1"

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from conftest import RULE_ID, RULE_REL
from detops.health import build_markdown, run_health, write_health_report
from detops.healthprobe import HealthProbeError, SourceProbe

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _write_manifest(repo, *, query: str = "index=test | head 1", include_artifact: bool = True):
    config = repo.load()
    compile_dir = config.build_dir / "compile" / "splunk"
    query_dir = compile_dir / "queries"
    query_dir.mkdir(parents=True, exist_ok=True)
    query_path = query_dir / f"{RULE_ID}.spl"
    query_path.write_text(query + "\n", encoding="utf-8")
    artifacts = []
    if include_artifact:
        artifact = compile_dir / "savedsearches.conf"
        artifact.write_text(f"[detops_{RULE_ID}]\nsearch = {query}\n", encoding="utf-8")
        artifacts.append("compile/splunk/savedsearches.conf")
    manifest = {
        "schema_version": 1,
        "rules": [{"id": RULE_ID, "path": RULE_REL, "title": "Test Encoded PowerShell"}],
        "targets": {
            "splunk": {
                "backend": "splunk",
                "artifact": "splunk_savedsearches",
                "enabled": True,
                "counts": {"compiled": 1, "excluded": 0, "failed": 0},
                "artifacts": artifacts,
                "error": None,
                "rules": [
                    {
                        "id": RULE_ID,
                        "path": RULE_REL,
                        "status": "compiled",
                        "query": query,
                        "query_file": f"compile/splunk/queries/{RULE_ID}.spl",
                    }
                ],
            }
        },
    }
    manifest_path = config.build_dir / "compile" / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return config


def _probe(**overrides) -> SourceProbe:
    values = {
        "events": 100,
        "latest_timestamp": NOW - timedelta(minutes=5),
        "future_events": 0,
        "hosts": 2,
        "required_present": {"process": 100},
        "eventcodes": ("1",),
        "sample_size": 5,
        "observed_types": {"process": "string"},
    }
    values.update(overrides)
    return SourceProbe(**values)


def _by_id(report: dict, check_id: str) -> list[dict]:
    return [check for check in report["checks"] if check["id"] == check_id]


def test_offline_health_passes(repo) -> None:
    repo.write_health()
    config = _write_manifest(repo)
    report = run_health(config)
    assert report["summary"]["fail"] == 0
    assert any(
        check["id"] == "schema_contract" and check["status"] == "pass" for check in report["checks"]
    )
    assert any(
        check["id"] == "meta_health" and check["status"] == "pass" for check in report["checks"]
    )
    assert any(
        check["id"] == "unrendered_tokens" and check["status"] == "pass"
        for check in report["checks"]
    )
    assert "Detection health report" in build_markdown(report)
    outputs = write_health_report(report, repo.root / "out")
    assert outputs["json"].is_file()
    assert outputs["markdown"].is_file()


def test_offline_health_detects_missing_artifact(repo) -> None:
    repo.write_health()
    config = _write_manifest(repo)
    (config.build_dir / "compile" / "splunk" / "savedsearches.conf").unlink()
    report = run_health(config)
    failures = _by_id(report, "meta_health")
    assert any(check["status"] == "fail" for check in failures)
    assert report["summary"]["fail"] >= 1


def test_offline_health_detects_unrendered_tokens(repo) -> None:
    repo.write_health()
    config = _write_manifest(repo, query="index=test {{ unresolved_token }}")
    report = run_health(config)
    assert any(check["status"] == "fail" for check in _by_id(report, "unrendered_tokens"))


def test_fixture_contract_detects_wrong_type_and_missing_field(repo) -> None:
    repo.write_health()
    _write_manifest(repo)
    bad_cases = [
        {
            "name": "wrong type",
            "expect": "match",
            "events": [{"Image": 123, "CommandLine": "powershell.exe -enc AAAA"}],
        }
    ]
    repo.write_test(cases=bad_cases)
    report = run_health(repo.load())
    contract = _by_id(report, "schema_contract")
    assert any(
        check["status"] == "fail" and "observed number" in check["message"] for check in contract
    )


def test_live_health_needs_credentials(repo, monkeypatch) -> None:
    repo.write_health()
    config = _write_manifest(repo)
    calls = []
    monkeypatch.setattr(
        "detops.health.probe_source",
        lambda *args, **kwargs: calls.append(1) or _probe(),
    )
    report = run_health(config, live=True, env={}, state_path=repo.root / "state.json", now=NOW)
    assert calls == []
    assert any(check["status"] == "fail" for check in _by_id(report, "bad_requests"))


def test_live_health_passes_and_detects_volume_drop(repo, monkeypatch) -> None:
    repo.write_health()
    config = _write_manifest(repo)
    holder = {"probe": _probe()}
    monkeypatch.setattr("detops.health.probe_source", lambda *args, **kwargs: holder["probe"])
    env = {"SPLUNK_URL": "https://splunk.example:8089", "SPLUNK_TOKEN": "token"}
    first = run_health(config, live=True, env=env, state_path=repo.root / "state.json", now=NOW)
    assert first["summary"]["fail"] == 0
    assert _by_id(first, "volume_trend")[0]["status"] == "info"

    holder["probe"] = _probe(events=40)
    second = run_health(config, live=True, env=env, state_path=repo.root / "state.json", now=NOW)
    assert any(check["status"] == "fail" for check in _by_id(second, "volume_trend"))
    assert any(check["status"] == "pass" for check in _by_id(second, "log_coverage"))


def test_schema_drift_requires_consecutive_runs(repo, monkeypatch) -> None:
    repo.write_health()
    config = _write_manifest(repo)
    holder = {"probe": _probe(required_present={"process": 0}, observed_types={})}
    monkeypatch.setattr("detops.health.probe_source", lambda *args, **kwargs: holder["probe"])
    env = {"SPLUNK_URL": "https://splunk.example:8089", "SPLUNK_TOKEN": "token"}
    state_path = repo.root / "state.json"

    reports = []
    for _ in range(4):
        reports.append(run_health(config, live=True, env=env, state_path=state_path, now=NOW))

    assert [check["status"] for check in _by_id(reports[0], "silent")] == ["info"]
    assert _by_id(reports[0], "new_drift") == []
    assert _by_id(reports[1], "new_drift") == []
    assert any(check["status"] == "fail" for check in _by_id(reports[2], "new_drift"))
    assert any(check["status"] == "fail" for check in _by_id(reports[3], "open_drift"))

    holder["probe"] = _probe()
    resolved = run_health(config, live=True, env=env, state_path=state_path, now=NOW)
    assert any(check["status"] == "info" for check in _by_id(resolved, "resolved_drift"))
    assert _by_id(resolved, "open_drift") == []


def test_live_index_not_found_is_index_health(repo, monkeypatch) -> None:
    repo.write_health()
    config = _write_manifest(repo)

    def fail(*args, **kwargs):
        raise HealthProbeError("index missing", code="index_not_found", status=404)

    monkeypatch.setattr("detops.health.probe_source", fail)
    report = run_health(
        config,
        live=True,
        env={"SPLUNK_URL": "https://splunk.example:8089", "SPLUNK_TOKEN": "token"},
        state_path=repo.root / "state.json",
        now=NOW,
    )
    assert any(check["status"] == "fail" for check in _by_id(report, "index_health"))


def test_health_requires_source_mapping(repo) -> None:
    repo.write_health(
        sources={
            "other": {
                "rules": ["does/not/match.yml"],
                "fixture_contract": {"Image": "string"},
                "splunk": {
                    "filter": "index=test",
                    "fields": {"required": {"process": "string"}},
                },
            }
        }
    )
    _write_manifest(repo)
    report = run_health(repo.load())
    assert any(
        check["status"] == "fail" and "not mapped" in check["message"]
        for check in _by_id(report, "schema_contract")
    )

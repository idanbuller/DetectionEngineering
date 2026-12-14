from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from detkit.runner import run_tests, write_junit
from detkit.sigma_cli import MatchResult, SigmaError


def _fake_match(rule_path, events, logsource, **kwargs):
    records = tuple(index + 1 for index, event in enumerate(events) if event.get("hit"))
    if any(event.get("boom") for event in events):
        raise SigmaError("simulated sigma failure")
    return MatchResult(matched=bool(records), records=records)


def test_runner_semantics(repo, monkeypatch) -> None:
    monkeypatch.setattr("detkit.runner.match_events", _fake_match)
    repo.write_test(
        cases=[
            {"name": "positive", "expect": "match", "events": [{"hit": True}]},
            {"name": "negative", "expect": "no_match", "events": [{"hit": False}]},
            {
                "name": "match-all-miss",
                "expect": "match",
                "match_all": True,
                "events": [{"hit": True}, {"hit": False}],
            },
            {"name": "false-positive", "expect": "no_match", "events": [{"hit": True}]},
            {"name": "execution-error", "expect": "match", "events": [{"boom": True}]},
        ]
    )
    run = run_tests(repo.load(), sigma_binary="fake-sigma")
    assert run.total == 5
    assert {result.case_name for result in run.failures} == {
        "match-all-miss",
        "false-positive",
        "execution-error",
    }
    error_result = next(result for result in run.failures if result.case_name == "execution-error")
    assert error_result.error == "simulated sigma failure"
    assert not run.passed


def test_rule_filter_limits_execution(repo, monkeypatch) -> None:
    monkeypatch.setattr("detkit.runner.match_events", _fake_match)
    run = run_tests(repo.load(), sigma_binary="fake-sigma", rule_filter="does-not-match-*")
    assert run.total == 0
    assert run.passed


def test_junit_counts_failures_and_errors(repo, monkeypatch) -> None:
    monkeypatch.setattr("detkit.runner.match_events", _fake_match)
    repo.write_test(
        cases=[
            {"name": "ok", "expect": "match", "events": [{"hit": True}]},
            {"name": "logic-failure", "expect": "no_match", "events": [{"hit": True}]},
            {"name": "execution-error", "expect": "match", "events": [{"boom": True}]},
        ]
    )
    run = run_tests(repo.load(), sigma_binary="fake-sigma")
    junit_path = repo.root / "build" / "tests.xml"
    write_junit(junit_path, run)
    root = ET.parse(junit_path).getroot()
    assert root.attrib["tests"] == "3"
    assert root.attrib["failures"] == "1"
    assert root.attrib["errors"] == "1"
    assert len(root.findall("testcase")) == 3


def test_runner_raises_on_bad_rule(repo) -> None:
    from detkit.runner import RunnerError

    path = repo.root / "rules" / "windows" / "process_creation" / "test_rule.yml"
    path.write_text("not: [valid", encoding="utf-8")
    with pytest.raises(RunnerError, match="cannot load rules"):
        run_tests(repo.load(), sigma_binary="fake-sigma")

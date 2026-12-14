"""Execute fixture tests against Sigma rules with the pySigma matching engine."""

from __future__ import annotations

import fnmatch
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config
from .rules import Rule, RuleLoadError, load_rules
from .sigma_cli import SigmaError, match_events, resolve_sigma_binary
from .testcases import TestFile, load_tests


class RunnerError(RuntimeError):
    """Raised when the test corpus itself cannot be loaded."""


@dataclass(frozen=True)
class CaseResult:
    rule_id: str
    rule_title: str
    rule_path: str
    test_path: str
    case_name: str
    expect: str
    passed: bool
    matched_records: tuple[int, ...] = ()
    event_count: int = 0
    error: str | None = None
    duration_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_title": self.rule_title,
            "rule_path": self.rule_path,
            "test_path": self.test_path,
            "case_name": self.case_name,
            "expect": self.expect,
            "passed": self.passed,
            "matched_records": list(self.matched_records),
            "event_count": self.event_count,
            "error": self.error,
            "duration_seconds": round(self.duration_seconds, 3),
        }


@dataclass
class TestRun:
    results: list[CaseResult] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def failures(self) -> list[CaseResult]:
        return [result for result in self.results if not result.passed]

    @property
    def passed(self) -> bool:
        return not self.failures

    @property
    def duration_seconds(self) -> float:
        return sum(result.duration_seconds for result in self.results)


def _selected_rule(rule: Rule, rule_filter: str | None) -> bool:
    if not rule_filter:
        return True
    return fnmatch.fnmatchcase(rule.rel_path, rule_filter) or rule_filter in rule.rel_path


def run_tests(
    config: Config,
    *,
    sigma_binary: str | None = None,
    rule_filter: str | None = None,
    test_filter: str | None = None,
) -> TestRun:
    binary = sigma_binary or resolve_sigma_binary()
    rules, rule_errors = load_rules(config.rules_dir)
    if rule_errors:
        details = "; ".join(f"{path}: {message}" for path, message in rule_errors)
        raise RunnerError(f"cannot load rules: {details}")
    tests, test_errors = load_tests(config.tests_dir)
    if test_errors:
        details = "; ".join(f"{path}: {message}" for path, message in test_errors)
        raise RunnerError(f"cannot load tests: {details}")

    rules_by_path = {rule.rel_path: rule for rule in rules}
    run = TestRun()
    for test in tests:
        rule = rules_by_path.get(test.rule_rel_path)
        if rule is None:
            continue
        if not _selected_rule(rule, rule_filter):
            continue
        for case in test.cases:
            if test_filter and test_filter.lower() not in case.name.lower():
                continue
            started = time.monotonic()
            error: str | None = None
            records: tuple[int, ...] = ()
            try:
                match = match_events(
                    rule.path,
                    list(case.events),
                    rule.logsource,
                    binary=binary,
                    cwd=config.root,
                )
                records = match.records
                if case.expect == "match":
                    passed = len(records) == len(case.events) if case.match_all else bool(records)
                else:
                    passed = not records
            except SigmaError as exc:
                error = str(exc)
                passed = False
            run.results.append(
                CaseResult(
                    rule_id=rule.id or "",
                    rule_title=rule.title,
                    rule_path=rule.rel_path,
                    test_path=test.rel_path,
                    case_name=case.name,
                    expect=case.expect,
                    passed=passed,
                    matched_records=records,
                    event_count=len(case.events),
                    error=error,
                    duration_seconds=time.monotonic() - started,
                )
            )
    return run


def write_junit(path: Path, run: TestRun) -> None:
    """Write JUnit XML for CI systems. Execution errors become <error> elements."""

    suite = ET.Element(
        "testsuite",
        {
            "name": "detops",
            "tests": str(run.total),
            "failures": str(sum(1 for item in run.results if not item.passed and not item.error)),
            "errors": str(sum(1 for item in run.results if item.error)),
            "skipped": "0",
            "time": f"{run.duration_seconds:.3f}",
        },
    )
    for result in run.results:
        testcase = ET.SubElement(
            suite,
            "testcase",
            {
                "classname": result.rule_id or result.rule_path,
                "name": f"{result.rule_title} :: {result.case_name}",
                "time": f"{result.duration_seconds:.3f}",
            },
        )
        if result.error:
            element = ET.SubElement(testcase, "error", {"message": result.error[:2000]})
            element.text = result.error
        elif not result.passed:
            if result.expect == "match":
                message = (
                    f"expected a match for {result.event_count} event(s), "
                    f"matched records={list(result.matched_records)}"
                )
            else:
                message = (
                    f"expected no match, but matched event record(s) {list(result.matched_records)}"
                )
            element = ET.SubElement(testcase, "failure", {"message": message})
            element.text = (
                f"rule={result.rule_path} test={result.test_path} case={result.case_name}"
            )
    tree = ET.ElementTree(suite)
    path.parent.mkdir(parents=True, exist_ok=True)
    tree.write(path, encoding="utf-8", xml_declaration=True)


def load_run_inputs(
    config: Config,
) -> tuple[list[Rule], list[TestFile]]:
    """Load rules/tests for callers that want to report load errors themselves."""

    try:
        rules, rule_errors = load_rules(config.rules_dir)
    except RuleLoadError as exc:  # pragma: no cover - defensive, load_rules catches per file
        raise RunnerError(str(exc)) from exc
    if rule_errors:
        raise RunnerError("; ".join(f"{path}: {message}" for path, message in rule_errors))
    tests, test_errors = load_tests(config.tests_dir)
    if test_errors:
        raise RunnerError("; ".join(f"{path}: {message}" for path, message in test_errors))
    return rules, tests

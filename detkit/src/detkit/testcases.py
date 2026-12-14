"""Vendor-neutral fixture test specifications."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

VALID_EXPECTATIONS = {"match", "no_match"}


class TestSpecError(ValueError):
    """Raised when a *.test.yml file is malformed."""


@dataclass(frozen=True)
class TestCase:
    name: str
    expect: str
    events: tuple[dict[str, Any], ...]
    match_all: bool = False


@dataclass(frozen=True)
class TestFile:
    path: Path
    rel_path: str
    rule_rel_path: str
    cases: tuple[TestCase, ...]
    description: str = ""


def normalize_rule_path(value: str, where: str) -> str:
    normalized = value.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized:
        raise TestSpecError(f"{where}: rule path must not be empty")
    if normalized.startswith("/") or ".." in normalized.split("/"):
        raise TestSpecError(f"{where}: rule path must be relative to the rules directory")
    return normalized


def load_test_file(path: Path, rel_path: str) -> TestFile:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise TestSpecError(f"could not parse YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise TestSpecError("test file must be a YAML mapping")
    rule_value = raw.get("rule")
    if not isinstance(rule_value, str):
        raise TestSpecError("missing string field 'rule'")
    rule_rel_path = normalize_rule_path(rule_value, rel_path)

    cases_raw = raw.get("cases")
    if not isinstance(cases_raw, list) or not cases_raw:
        raise TestSpecError("'cases' must be a non-empty list")

    cases: list[TestCase] = []
    seen_names: set[str] = set()
    for index, case_raw in enumerate(cases_raw):
        where = f"cases[{index}]"
        if not isinstance(case_raw, dict):
            raise TestSpecError(f"{where}: must be a mapping")
        name = case_raw.get("name")
        if not isinstance(name, str) or not name.strip():
            raise TestSpecError(f"{where}: missing string field 'name'")
        name = name.strip()
        if name in seen_names:
            raise TestSpecError(f"{where}: duplicate case name '{name}'")
        seen_names.add(name)

        expect = case_raw.get("expect")
        if expect not in VALID_EXPECTATIONS:
            raise TestSpecError(f"{where}: 'expect' must be 'match' or 'no_match'")
        match_all = case_raw.get("match_all", False)
        if not isinstance(match_all, bool):
            raise TestSpecError(f"{where}: 'match_all' must be true or false")
        if expect == "no_match" and match_all:
            raise TestSpecError(f"{where}: 'match_all' is only valid with expect: match")

        events_raw = case_raw.get("events")
        if not isinstance(events_raw, list) or not events_raw:
            raise TestSpecError(f"{where}: 'events' must be a non-empty list")
        events: list[dict[str, Any]] = []
        for event_index, event in enumerate(events_raw):
            if not isinstance(event, dict) or not event:
                raise TestSpecError(f"{where}.events[{event_index}]: must be a non-empty mapping")
            events.append(event)
        cases.append(
            TestCase(
                name=name,
                expect=expect,
                events=tuple(events),
                match_all=match_all,
            )
        )

    description = raw.get("description", "")
    if not isinstance(description, str):
        description = ""
    return TestFile(
        path=path,
        rel_path=rel_path,
        rule_rel_path=rule_rel_path,
        cases=tuple(cases),
        description=description.strip(),
    )


def discover_test_paths(tests_dir: Path) -> list[Path]:
    if not tests_dir.is_dir():
        return []
    paths = [
        path
        for path in tests_dir.rglob("*")
        if path.is_file()
        and path.name.lower().endswith((".test.yml", ".test.yaml"))
        and not path.name.startswith(".")
    ]
    return sorted(paths, key=lambda item: item.relative_to(tests_dir).as_posix())


def load_tests(tests_dir: Path) -> tuple[list[TestFile], list[tuple[str, str]]]:
    tests: list[TestFile] = []
    errors: list[tuple[str, str]] = []
    for path in discover_test_paths(tests_dir):
        rel_path = path.relative_to(tests_dir).as_posix()
        try:
            tests.append(load_test_file(path, rel_path))
        except TestSpecError as exc:
            errors.append((rel_path, str(exc)))
    return tests, errors

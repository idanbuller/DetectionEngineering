#!/usr/bin/env python3
"""Live-validate the compiled Sentinel KQL against fixture events in a local Kusto emulator.

The emulator supplies the Kusto query engine; the ARM template is the deployable Sentinel
artifact. No Azure subscription is required for this query-level validation. The harness is
intended for the disposable emulator: it drops and recreates its two fixture tables before it
loads the rows.

Environment:
  KUSTO_URL (default: http://127.0.0.1:18080)
  KUSTO_DATABASE (default: NetDefaultDB)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "detops" / "src"))

from detops.config import load_config  # noqa: E402
from detops.healthprobe import flatten_mapping  # noqa: E402
from detops.healthspec import load_sources  # noqa: E402
from detops.rules import load_rules  # noqa: E402
from detops.testcases import TestFile, load_tests  # noqa: E402

PROCESS_SOURCES = {
    "windows_process_creation",
    "linux_process_creation",
    "macos_process_creation",
}
REGISTRY_SOURCES = {"windows_registry_set"}

PROCESS_TABLE = "DeviceProcessEvents"
REGISTRY_TABLE = "DeviceRegistryEvents"

ECS_FIELD_MAP = {
    "Image": "process.executable",
    "ParentImage": "process.parent.executable",
    "CommandLine": "process.command_line",
    "OriginalFileName": "process.pe.original_file_name",
    "User": "user.name",
    "TargetObject": "registry.path",
    "Details": "registry.data.strings",
}

PROCESS_COLUMNS = [
    "TimeGenerated",
    "DeviceId",
    "FolderPath",
    "ProcessCommandLine",
    "ProcessVersionInfoOriginalFileName",
    "InitiatingProcessFolderPath",
    "detops_test_id",
    "detops_rule",
    "detops_run",
    "detops_case",
    "detops_source",
]
REGISTRY_COLUMNS = [
    "TimeGenerated",
    "DeviceId",
    "RegistryKey",
    "RegistryValueData",
    "detops_test_id",
    "detops_rule",
    "detops_run",
    "detops_case",
    "detops_source",
]

PARENT_FALLBACK = {
    "windows_process_creation": r"C:\Windows\explorer.exe",
    "linux_process_creation": "/bin/bash",
    "macos_process_creation": "/bin/zsh",
}


@dataclass
class PreparedCase:
    name: str
    expect: str
    match_all: bool
    ids: list[str]


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _now() -> str:
    return (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )


def _q(value: Any) -> str:
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return '"' + text.replace("\n", "\\n").replace("\r", "\\r") + '"'


def _process_row(
    values: dict[str, Any], base: dict[str, Any], source_name: str
) -> dict[str, str]:
    row = {column: "" for column in PROCESS_COLUMNS}
    row.update(
        {
            "TimeGenerated": _now(),
            "DeviceId": f"detops-{source_name}",
            "FolderPath": str(values.get("process.executable") or ""),
            "ProcessCommandLine": str(values.get("process.command_line") or ""),
            "ProcessVersionInfoOriginalFileName": str(
                values.get("process.pe.original_file_name") or ""
            ),
            "InitiatingProcessFolderPath": str(
                values.get("process.parent.executable") or ""
            ),
        }
    )
    if not row["ProcessVersionInfoOriginalFileName"] and row["FolderPath"]:
        row["ProcessVersionInfoOriginalFileName"] = _basename(row["FolderPath"])
    if not row["InitiatingProcessFolderPath"]:
        row["InitiatingProcessFolderPath"] = PARENT_FALLBACK.get(source_name, "")
    row.update(base)
    return row


def _registry_row(
    values: dict[str, Any], base: dict[str, Any], source_name: str
) -> dict[str, str]:
    row = {column: "" for column in REGISTRY_COLUMNS}
    row.update(
        {
            "TimeGenerated": _now(),
            "DeviceId": f"detops-{source_name}",
            "RegistryKey": str(values.get("registry.path") or ""),
            "RegistryValueData": str(values.get("registry.data.strings") or ""),
        }
    )
    row.update(base)
    return row


def _prepare_rows(
    rules: list[Any],
    tests: list[TestFile],
    sources: dict[str, Any],
    compiled_rules: set[str],
    run_id: str,
) -> tuple[list[dict[str, str]], list[dict[str, str]], dict[str, list[PreparedCase]]]:
    source_by_rule = {
        rule.rel_path: source.name
        for rule in rules
        for source in sources.values()
        if source.matches_rule(rule.rel_path)
    }
    rules_by_rel = {rule.rel_path: rule for rule in rules}
    cases_by_rule: dict[str, list[PreparedCase]] = {}
    process_rows: list[dict[str, str]] = []
    registry_rows: list[dict[str, str]] = []
    for test in tests:
        if test.rule_rel_path not in compiled_rules:
            continue
        rule = rules_by_rel.get(test.rule_rel_path)
        source_name = source_by_rule.get(test.rule_rel_path)
        if rule is None or source_name is None:
            raise RuntimeError(f"test {test.rel_path} maps to no rule/source")
        cases_by_rule.setdefault(test.rule_rel_path, [])
        for case_index, case in enumerate(test.cases):
            ids: list[str] = []
            for event_index, raw_event in enumerate(case.events):
                native = flatten_mapping(raw_event)
                native = {
                    ECS_FIELD_MAP.get(key, key): value for key, value in native.items()
                }
                test_hash = hashlib.sha1(test.rel_path.encode("utf-8")).hexdigest()[:6]
                test_id = (
                    f"{run_id}:{rule.path.stem}:{test_hash}:{case_index}:{event_index}"
                )
                base = {
                    "detops_test_id": test_id,
                    "detops_rule": test.rule_rel_path,
                    "detops_run": run_id,
                    "detops_case": case.name,
                    "detops_source": source_name,
                }
                if source_name in PROCESS_SOURCES:
                    process_rows.append(_process_row(native, base, source_name))
                elif source_name in REGISTRY_SOURCES:
                    registry_rows.append(_registry_row(native, base, source_name))
                else:
                    continue
                ids.append(test_id)
            cases_by_rule[test.rule_rel_path].append(
                PreparedCase(
                    name=case.name,
                    expect=case.expect,
                    match_all=case.match_all,
                    ids=ids,
                )
            )
    return process_rows, registry_rows, cases_by_rule


def _mgmt(
    session: requests.Session, url: str, database: str, csl: str
) -> dict[str, Any]:
    response = session.post(
        f"{url}/v1/rest/mgmt",
        json={"db": database, "csl": csl},
        timeout=120,
    )
    if response.status_code >= 400:
        raise RuntimeError(
            f"Kusto management command failed ({response.status_code}): {response.text[:800]}"
        )
    return response.json()


def _query(
    session: requests.Session, url: str, database: str, csl: str
) -> list[dict[str, Any]]:
    response = session.post(
        f"{url}/v1/rest/query",
        json={"db": database, "csl": csl},
        timeout=120,
    )
    if response.status_code >= 400:
        raise RuntimeError(
            f"Kusto query failed ({response.status_code}): {response.text[:800]}"
        )
    tables = response.json().get("Tables") or []
    if not tables:
        return []
    table = tables[0]
    columns = [column.get("ColumnName") for column in table.get("Columns", [])]
    return [dict(zip(columns, row)) for row in table.get("Rows", [])]


def _datatable(columns: list[str], rows: list[dict[str, str]]) -> str:
    if not rows:
        return ""
    schema = ", ".join(f"{column}:string" for column in columns)
    body = ", ".join(_q(row.get(column, "")) for row in rows for column in columns)
    return f"datatable({schema}) [{body}]"


def _reset_table(
    session: requests.Session,
    url: str,
    database: str,
    table: str,
    columns: list[str],
) -> None:
    _mgmt(session, url, database, f".drop table {table} ifexists")
    schema = ", ".join(f"{column}:string" for column in columns)
    _mgmt(session, url, database, f".create table {table} ({schema})")


def _wait(session: requests.Session, url: str, timeout: int = 300) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            response = session.post(
                f"{url}/v1/rest/mgmt", json={"csl": ".show cluster"}, timeout=20
            )
            if response.status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(3)
    raise RuntimeError(f"Kusto emulator did not become ready within {timeout}s")


def _evaluate(cases: list[PreparedCase], returned: set[str]) -> tuple[bool, list[str]]:
    failures: list[str] = []
    for case in cases:
        matched = [test_id for test_id in case.ids if test_id in returned]
        if case.expect == "match":
            ok = len(matched) == len(case.ids) if case.match_all else bool(matched)
            if not ok:
                failures.append(
                    f"{case.name}: expected match, matched {len(matched)}/{len(case.ids)}"
                )
        elif matched:
            failures.append(
                f"{case.name}: expected no_match, matched {len(matched)} event(s)"
            )
    return not failures, failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Live-validate compiled Sentinel KQL with Kusto."
    )
    parser.add_argument(
        "--url", default=os.environ.get("KUSTO_URL", "http://127.0.0.1:18080")
    )
    parser.add_argument(
        "--database", default=os.environ.get("KUSTO_DATABASE", "NetDefaultDB")
    )
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args(argv)

    config = load_config(ROOT / "detops.yml")
    rules, rule_errors = load_rules(config.rules_dir)
    if rule_errors:
        print("error: could not load rules: " + str(rule_errors[:3]), file=sys.stderr)
        return 2
    tests, test_errors = load_tests(config.tests_dir)
    if test_errors:
        print("error: could not load tests: " + str(test_errors[:3]), file=sys.stderr)
        return 2
    sources = load_sources(config.health.sources_path(ROOT))
    manifest_path = config.build_dir / "compile" / "manifest.json"
    if not manifest_path.is_file():
        print(
            "error: build/compile/manifest.json missing; run 'detops compile' first",
            file=sys.stderr,
        )
        return 2
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = manifest.get("targets", {}).get("sentinel")
    if not isinstance(target, dict):
        print("error: compiled manifest has no sentinel target", file=sys.stderr)
        return 2

    compiled = [
        entry for entry in target.get("rules", []) if entry.get("status") == "compiled"
    ]
    compiled_rules = {entry["path"] for entry in compiled}
    run_id = uuid.uuid4().hex[:10]
    process_rows, registry_rows, cases_by_rule = _prepare_rows(
        rules, tests, sources, compiled_rules, run_id
    )
    session = requests.Session()
    base = args.url.rstrip("/")
    try:
        _wait(session, base, args.timeout)
        _reset_table(session, base, args.database, PROCESS_TABLE, PROCESS_COLUMNS)
        _reset_table(session, base, args.database, REGISTRY_TABLE, REGISTRY_COLUMNS)
        if process_rows:
            _mgmt(
                session,
                base,
                args.database,
                f".set-or-append {PROCESS_TABLE} <| {_datatable(PROCESS_COLUMNS, process_rows)}",
            )
        if registry_rows:
            _mgmt(
                session,
                base,
                args.database,
                f".set-or-append {REGISTRY_TABLE} <| {_datatable(REGISTRY_COLUMNS, registry_rows)}",
            )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(
        f"Prepared {len(process_rows) + len(registry_rows)} fixture event(s) for run {run_id}."
    )
    failures = 0
    for entry in compiled:
        rule_rel = entry["path"]
        title = entry.get("title") or rule_rel
        rule_cases = cases_by_rule.get(rule_rel, [])
        if not rule_cases:
            print(f"FAIL {title}: no fixture cases were prepared")
            failures += 1
            continue
        try:
            rows = _query(session, base, args.database, str(entry["query"]).strip())
        except Exception as exc:
            print(f"FAIL {title}: {exc}")
            failures += 1
            continue
        returned = {
            row.get("detops_test_id") for row in rows if row.get("detops_test_id")
        }
        ok, rule_failures = _evaluate(rule_cases, returned)
        if ok:
            print(f"PASS {title} ({len(returned)} fixture hit(s))")
        else:
            failures += 1
            print(f"FAIL {title}: " + "; ".join(rule_failures))
    # Also prove the generated Sentinel ARM template is valid JSON with one resource per rule.
    artifact = next(
        (
            config.build_dir / item
            for item in target.get("artifacts", [])
            if item.endswith(".json")
        ),
        None,
    )
    if artifact is None or not artifact.is_file():
        print("FAIL Sentinel ARM artifact is missing")
        failures += 1
    else:
        try:
            template = json.loads(artifact.read_text(encoding="utf-8"))
            resources = template.get("resources", [])
            if len(resources) != len(compiled):
                raise ValueError(
                    f"template has {len(resources)} resources for {len(compiled)} rules"
                )
            print(
                f"PASS Sentinel ARM template ({len(resources)} scheduled rule resources)"
            )
        except Exception as exc:
            print(f"FAIL Sentinel ARM template: {exc}")
            failures += 1
    print(f"{len(compiled) - failures} rule(s) passed, {failures} failed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Live-validate the curated Elastic EQL rules and health contracts in real Elasticsearch.

This is a self-contained lab harness. It:
  1. reads the Sigma fixtures and the health/source contracts,
  2. maps fixture fields to the ECS names used by the compiled EQL rules,
  3. creates the indices the lab needs and ingests the fixture events,
  4. runs every compiled EQL query against its own fixture index,
  5. prints pass/fail per rule and per case.

It intentionally does not deploy rules; use `detops deploy elastic` against Kibana for that.

Environment:
  ELASTIC_URL (default: http://127.0.0.1:19200)
  ELASTIC_API_KEY (required)
  ELASTIC_INSECURE=true for a self-signed local instance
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
import urllib3

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "detops" / "src"))

from detops.config import load_config  # noqa: E402
from detops.healthprobe import flatten_mapping  # noqa: E402
from detops.healthspec import load_sources  # noqa: E402
from detops.rules import Rule, load_rules  # noqa: E402
from detops.testcases import TestFile, load_tests  # noqa: E402

PARENT_FALLBACK = {
    "windows_process_creation": r"C:\Windows\explorer.exe",
    "linux_process_creation": "/bin/bash",
    "macos_process_creation": "/bin/zsh",
}

# Native Sigma/Sysmon fixture field -> ECS field used by the compiled EQL.
ECS_FIELD_MAP = {
    "Image": "process.executable",
    "ParentImage": "process.parent.executable",
    "CommandLine": "process.command_line",
    "ParentCommandLine": "process.parent.command_line",
    "OriginalFileName": "process.pe.original_file_name",
    "User": "user.name",
    "TargetObject": "registry.path",
    "Details": "registry.data.strings",
}

HEALTH_INDEX_PREFIX = {
    "windows_process_creation": "logs-windows.sysmon_operational",
    "windows_registry_set": "logs-windows.sysmon_operational",
    "linux_process_creation": "logs-linux.sysmon",
    "macos_process_creation": "logs-macos.endpoint",
}

INDEX_PROPERTIES = {
    "@timestamp": {"type": "date"},
    "process.executable": {"type": "keyword"},
    "process.parent.executable": {"type": "keyword"},
    "process.command_line": {"type": "keyword"},
    "process.parent.command_line": {"type": "keyword"},
    "process.pe.original_file_name": {"type": "keyword"},
    "registry.path": {"type": "keyword"},
    "registry.data.strings": {"type": "keyword"},
    "host.name": {"type": "keyword"},
    "event.code": {"type": "keyword"},
    "user.name": {"type": "keyword"},
    "detops_test_id": {"type": "keyword"},
    "detops_run": {"type": "keyword"},
    "detops_rule": {"type": "keyword"},
    "detops_source": {"type": "keyword"},
    "detops_case": {"type": "keyword"},
}


@dataclass
class PreparedCase:
    name: str
    expect: str
    match_all: bool
    ids: list[str]


def _truthy(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _safe_index_part(value: str) -> str:
    return "".join(ch.lower() if ch.isalnum() else "-" for ch in value).strip("-")[:80]


def _now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _headers(env: dict[str, str]) -> dict[str, str]:
    key = env.get("ELASTIC_API_KEY", "").strip()
    if not key:
        raise RuntimeError("set ELASTIC_API_KEY")
    return {
        "Authorization": f"ApiKey {key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _prepare_events(
    rules: list[Rule],
    tests: list[TestFile],
    sources: dict[str, Any],
    run_id: str,
) -> tuple[
    dict[str, list[dict[str, Any]]],
    dict[str, list[dict[str, Any]]],
    dict[str, list[PreparedCase]],
    dict[str, str],
]:
    source_by_rule = {
        rule.rel_path: source.name
        for rule in rules
        for source in sources.values()
        if source.matches_rule(rule.rel_path)
    }
    rules_by_rel = {rule.rel_path: rule for rule in rules}
    cases_by_rule: dict[str, list[PreparedCase]] = {rule.rel_path: [] for rule in rules}
    query_docs: dict[str, list[dict[str, Any]]] = {}
    health_docs: dict[str, list[dict[str, Any]]] = {}
    query_index_by_rule: dict[str, str] = {}
    health_index_by_source: dict[str, str] = {}
    index_meta: dict[str, SourceMeta] = {}
    timestamp = _now()

    for test in tests:
        source_name = source_by_rule.get(test.rule_rel_path)
        if source_name is None:
            raise RuntimeError(
                f"test {test.rel_path} maps to a rule with no health source"
            )
        source = sources[source_name]
        fields = source.elastic
        if fields is None:
            continue
        rule = rules_by_rel[test.rule_rel_path]
        query_index = f"detops-eql-{run_id}-{_safe_index_part(rule.path.stem)}"
        query_index_by_rule[rule.rel_path] = query_index
        query_docs.setdefault(query_index, [])
        if source_name not in health_index_by_source:
            health_prefix = HEALTH_INDEX_PREFIX.get(source_name)
            if health_prefix is None:
                raise RuntimeError(
                    f"no Elastic health index prefix for source {source_name}"
                )
            health_index = f"{health_prefix}-{run_id}"
            health_docs.setdefault(health_index, [])
            health_index_by_source[source_name] = health_index
            index_meta.setdefault(
                health_index, SourceMeta(source=source_name, kind="health")
            )
        for case_index, case in enumerate(test.cases):
            ids: list[str] = []
            for event_index, raw_event in enumerate(case.events):
                native = flatten_mapping(raw_event)
                mapped = {
                    ECS_FIELD_MAP.get(key, key): value for key, value in native.items()
                }
                test_hash = hashlib.sha1(test.rel_path.encode("utf-8")).hexdigest()[:6]
                test_id = (
                    f"{run_id}:{rule.path.stem}:{test_hash}:{case_index}:{event_index}"
                )
                common = {
                    "@timestamp": timestamp,
                    "host.name": f"detops-{source_name}",
                    "detops_test_id": test_id,
                    "detops_run": run_id,
                    "detops_rule": test.rule_rel_path,
                    "detops_source": source_name,
                    "detops_case": case.name,
                }
                if fields.eventcode:
                    if not fields.expected_eventcodes:
                        raise RuntimeError(
                            f"{source_name}: eventcode configured without expected codes"
                        )
                    common[fields.eventcode] = fields.expected_eventcodes[0]
                query_event = {**mapped, **common}
                query_docs[query_index].append(query_event)
                health_event = {**query_event}
                for field in fields.required:
                    if field in health_event:
                        continue
                    if field == "process.pe.original_file_name":
                        executable = health_event.get("process.executable")
                        if isinstance(executable, str) and executable:
                            health_event[field] = _basename(executable)
                    elif field == "process.parent.executable":
                        fallback = PARENT_FALLBACK.get(source_name)
                        if fallback:
                            health_event[field] = fallback
                missing = [
                    field for field in fields.required if field not in health_event
                ]
                if missing:
                    raise RuntimeError(
                        f"{test.rel_path} case {case.name!r}: cannot supply required "
                        f"Elastic field(s): {', '.join(missing)}"
                    )
                health_docs[health_index_by_source[source_name]].append(health_event)
                ids.append(test_id)
            cases_by_rule[test.rule_rel_path].append(
                PreparedCase(
                    name=case.name,
                    expect=case.expect,
                    match_all=case.match_all,
                    ids=ids,
                )
            )
    return query_docs, health_docs, cases_by_rule, query_index_by_rule


@dataclass(frozen=True)
class SourceMeta:
    source: str
    kind: str


def _create_health_templates(
    session: requests.Session,
    base: str,
    headers: dict[str, str],
    verify: bool,
) -> None:
    for prefix in sorted(set(HEALTH_INDEX_PREFIX.values())):
        template_name = f"detops-live-{_safe_index_part(prefix)}"
        response = session.put(
            f"{base}/_index_template/{template_name}",
            headers=headers,
            json={
                "index_patterns": [f"{prefix}-*"],
                "data_stream": {},
                "priority": 500,
                "template": {
                    "settings": {
                        "index": {"number_of_shards": 1, "number_of_replicas": 0}
                    },
                    "mappings": {"properties": INDEX_PROPERTIES},
                },
            },
            timeout=60,
            verify=verify,
        )
        if response.status_code >= 400:
            raise RuntimeError(
                f"could not create data-stream template {template_name}: "
                f"{response.status_code} {response.text[:500]}"
            )


def _create_data_stream(
    session: requests.Session,
    base: str,
    headers: dict[str, str],
    name: str,
    verify: bool,
) -> None:
    response = session.put(
        f"{base}/_data_stream/{name}",
        headers=headers,
        timeout=60,
        verify=verify,
    )
    if response.status_code >= 400:
        raise RuntimeError(
            f"could not create data stream {name}: {response.status_code} {response.text[:500]}"
        )


def _create_index(
    session: requests.Session,
    base: str,
    headers: dict[str, str],
    index: str,
    verify: bool,
    *,
    must_be_new: bool,
) -> None:
    response = session.put(
        f"{base}/{index}",
        headers=headers,
        json={
            "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
            "mappings": {"properties": INDEX_PROPERTIES},
        },
        timeout=60,
        verify=verify,
    )
    if (
        response.status_code == 400
        and "resource_already_exists_exception" in response.text
    ):
        if must_be_new:
            raise RuntimeError(
                f"index {index} already exists. Use a fresh Elasticsearch instance for a clean lab run."
            )
        return
    if response.status_code >= 400:
        raise RuntimeError(
            f"could not create index {index}: {response.status_code} {response.text[:500]}"
        )


def _bulk(
    session: requests.Session,
    base: str,
    headers: dict[str, str],
    docs_by_index: dict[str, list[dict[str, Any]]],
    verify: bool,
    *,
    data_streams: set[str] | None = None,
) -> None:
    lines: list[str] = []
    count = 0
    streams = data_streams or set()
    for index, docs in docs_by_index.items():
        action = "create" if index in streams else "index"
        for doc in docs:
            lines.append(json.dumps({action: {"_index": index}}, separators=(",", ":")))
            lines.append(json.dumps(doc, separators=(",", ":")))
            count += 1
    if not count:
        return
    response = session.post(
        f"{base}/_bulk",
        headers={**headers, "Content-Type": "application/x-ndjson"},
        params={"refresh": "true"},
        data="\n".join(lines) + "\n",
        timeout=120,
        verify=verify,
    )
    if response.status_code >= 400:
        raise RuntimeError(f"Elasticsearch bulk request failed: {response.text[:800]}")
    payload = response.json()
    if payload.get("errors"):
        bad = []
        for item in payload.get("items", []):
            result = next(iter(item.values()), {})
            if result.get("error"):
                bad.append(item)
        raise RuntimeError(f"Elasticsearch bulk ingest had errors: {bad[:2]}")


def _eql_search(
    session: requests.Session,
    base: str,
    headers: dict[str, str],
    index: str,
    query: str,
    verify: bool,
    size: int = 1000,
) -> set[str]:
    response = session.post(
        f"{base}/{index}/_eql/search",
        headers=headers,
        json={"query": query, "size": size},
        timeout=120,
        verify=verify,
    )
    if response.status_code >= 400:
        raise RuntimeError(
            f"EQL search failed ({response.status_code}): {response.text[:1000]}"
        )
    payload = response.json()
    returned: set[str] = set()
    hits = payload.get("hits", {})
    for event in hits.get("events", []):
        source = event.get("_source", {})
        test_id = source.get("detops_test_id")
        if test_id:
            returned.add(test_id)
    for sequence in hits.get("sequences", []):
        for event in sequence.get("events", []):
            test_id = event.get("_source", {}).get("detops_test_id")
            if test_id:
                returned.add(test_id)
    return returned


def _evaluate_rule(
    cases: list[PreparedCase], returned: set[str]
) -> tuple[bool, list[str]]:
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
        description="Live-validate compiled Elastic EQL with fixtures."
    )
    parser.add_argument(
        "--url", default=os.environ.get("ELASTIC_URL", "http://127.0.0.1:19200")
    )
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--keep-run", action="store_true")
    args = parser.parse_args(argv)

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    env = {key: value for key, value in os.environ.items() if value}
    verify = not _truthy(env.get("ELASTIC_INSECURE"))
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
    target = manifest.get("targets", {}).get("elastic")
    if not isinstance(target, dict):
        print("error: compiled manifest has no elastic target", file=sys.stderr)
        return 2

    run_id = uuid.uuid4().hex[:10]
    query_docs, health_docs, cases_by_rule, query_index_by_rule = _prepare_events(
        rules, tests, sources, run_id
    )
    session = requests.Session()
    headers = _headers(env)
    base = args.url.rstrip("/")
    # The per-rule indices are run-scoped; the health data streams are used so the lab
    # exercises the same logs-* namespace the compiled rules and health checks target.
    try:
        _create_health_templates(session, base, headers, verify)
        for index, docs in query_docs.items():
            _create_index(session, base, headers, index, verify, must_be_new=False)
        for index in health_docs:
            _create_data_stream(session, base, headers, index, verify)
        prepared_query = sum(len(docs) for docs in query_docs.values())
        prepared_health = sum(len(docs) for docs in health_docs.values())
        print(
            f"Prepared {prepared_query} query fixture event(s) and {prepared_health} health "
            f"fixture event(s) for run {run_id}; indexing..."
        )
        _bulk(
            session,
            base,
            headers,
            {**query_docs, **health_docs},
            verify,
            data_streams=set(health_docs),
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # Verify the documents are searchable before running EQL.
    deadline = time.monotonic() + args.timeout
    while True:
        response = session.post(
            f"{base}/_refresh",
            headers=headers,
            timeout=30,
            verify=verify,
        )
        if response.status_code < 400:
            break
        if time.monotonic() >= deadline:
            print(
                f"error: could not refresh indices: {response.text[:300]}",
                file=sys.stderr,
            )
            return 2
        time.sleep(2)

    failures = 0
    compiled = [
        entry for entry in target.get("rules", []) if entry.get("status") == "compiled"
    ]
    for entry in compiled:
        rule_rel = entry["path"]
        rule_cases = cases_by_rule.get(rule_rel, [])
        title = entry.get("title") or rule_rel
        query_index = query_index_by_rule.get(rule_rel)
        if query_index is None:
            print(f"FAIL {title}: no Elastic query index was prepared")
            failures += 1
            continue
        if not rule_cases:
            print(f"FAIL {title}: no fixture cases were prepared")
            failures += 1
            continue
        try:
            returned = _eql_search(
                session, base, headers, query_index, str(entry["query"]).strip(), verify
            )
        except Exception as exc:
            print(f"FAIL {title}: {exc}")
            failures += 1
            continue
        ok, rule_failures = _evaluate_rule(rule_cases, returned)
        if ok:
            print(f"PASS {title} ({len(returned)} fixture hit(s))")
        else:
            failures += 1
            print(f"FAIL {title}: " + "; ".join(rule_failures))
    if args.keep_run:
        print(f"RUN_ID={run_id}")
    print(f"{len(compiled) - failures} rule(s) passed, {failures} failed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

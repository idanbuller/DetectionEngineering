#!/usr/bin/env python3
"""Live-validate the curated Splunk queries against fixture events in a real Splunk instance.

This is an example integration harness for a disposable/local Splunk. It:
  1. reads the Sigma fixtures and the Splunk field-mapping pipeline,
  2. translates fixture events to the Splunk field names the compiled queries expect,
  3. sends them to Splunk over HEC with the timestamps/sourcetypes health checks need,
  4. executes every compiled Splunk query and checks positive/negative expectations.

It does not deploy saved searches; use `detops deploy splunk` for that.

Environment:
  SPLUNK_URL, SPLUNK_TOKEN (or SPLUNK_USERNAME/SPLUNK_PASSWORD) for the management API
  SPLUNK_HEC_URL, SPLUNK_HEC_TOKEN for HEC
  SPLUNK_INDEX (default: security)
  SPLUNK_INSECURE=true for a self-signed local instance
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests
import urllib3
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "detops" / "src"))

from detops.config import Config, load_config  # noqa: E402
from detops.healthprobe import flatten_mapping  # noqa: E402
from detops.healthspec import SourceSpec, load_sources  # noqa: E402
from detops.rules import Rule, load_rules  # noqa: E402
from detops.testcases import TestFile, load_tests  # noqa: E402

PARENT_FALLBACK = {
    "windows_process_creation": r"C:\Windows\explorer.exe",
    "linux_process_creation": "/bin/bash",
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


def _field_map(root: Path) -> dict[str, str]:
    path = root / "pipelines" / "splunk" / "field_mappings.yml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    for transformation in data.get("transformations", []):
        if transformation.get("id") == "map_cim_fields":
            return dict(transformation.get("mapping", {}))
    return {}


def _sourcetype(fields) -> str:
    assert fields.filter is not None
    match = re.search(r'sourcetype="([^"]+)"', fields.filter) or re.search(
        r"sourcetype=(\S+)", fields.filter
    )
    if not match:
        raise RuntimeError(f"cannot extract sourcetype from Splunk filter: {fields.filter!r}")
    return match.group(1)


def _prepare_events(
    config: Config,
    rules: list[Rule],
    tests: list[TestFile],
    sources: dict[str, SourceSpec],
    field_map: dict[str, str],
    run_id: str,
    index: str,
    ingest_time: int,
) -> tuple[list[dict[str, Any]], dict[str, list[PreparedCase]]]:
    source_by_rule = {
        rule.rel_path: source.name
        for rule in rules
        for source in sources.values()
        if source.matches_rule(rule.rel_path)
    }
    rules_by_rel = {rule.rel_path: rule for rule in rules}
    cases_by_rule: dict[str, list[PreparedCase]] = {rule.rel_path: [] for rule in rules}
    records: list[dict[str, Any]] = []

    for test in tests:
        source_name = source_by_rule.get(test.rule_rel_path)
        if source_name is None:
            raise RuntimeError(f"test {test.rel_path} maps to a rule with no health source")
        source = sources[source_name]
        fields = source.splunk
        if fields is None:
            continue
        rule = rules_by_rel[test.rule_rel_path]
        sourcetype = _sourcetype(fields)
        for case_index, case in enumerate(test.cases):
            ids: list[str] = []
            for event_index, raw_event in enumerate(case.events):
                native = flatten_mapping(raw_event)
                target = {field_map.get(key, key): value for key, value in native.items()}
                if fields.eventcode and fields.eventcode not in target:
                    if not fields.expected_eventcodes:
                        raise RuntimeError(f"{source_name}: eventcode configured without expected codes")
                    target[fields.eventcode] = fields.expected_eventcodes[0]
                if "process_name" in fields.required and "process_name" not in target:
                    process = target.get("process")
                    if isinstance(process, str) and process:
                        target["process_name"] = _basename(process)
                if "parent_process" in fields.required and "parent_process" not in target:
                    fallback = PARENT_FALLBACK.get(source_name)
                    if fallback:
                        target["parent_process"] = fallback
                missing = [field for field in fields.required if field not in target]
                if missing:
                    raise RuntimeError(
                        f"{test.rel_path} case {case.name!r}: cannot supply required "
                        f"Splunk field(s): {', '.join(missing)}"
                    )
                test_hash = hashlib.sha1(test.rel_path.encode("utf-8")).hexdigest()[:6]
                test_id = f"{run_id}:{rule.path.stem}:{test_hash}:{case_index}:{event_index}"
                target["detops_test_id"] = test_id
                target["detops_run"] = run_id
                target["detops_rule"] = test.rule_rel_path
                target["detops_source"] = source_name
                target["detops_case"] = case.name
                host = f"detops-{source_name}"
                records.append(
                    {
                        "time": ingest_time,
                        "host": host,
                        "index": index,
                        "sourcetype": sourcetype,
                        "source": "detops-live-validation",
                        "event": target,
                    }
                )
                ids.append(test_id)
            cases_by_rule[test.rule_rel_path].append(
                PreparedCase(
                    name=case.name,
                    expect=case.expect,
                    match_all=case.match_all,
                    ids=ids,
                )
            )
    return records, cases_by_rule


def _auth(env: dict[str, str]) -> tuple[dict[str, str], tuple[str, str] | None]:
    token = env.get("SPLUNK_TOKEN", "").strip()
    if token:
        return {"Authorization": f"Bearer {token}", "Accept": "application/json"}, None
    username = env.get("SPLUNK_USERNAME", "").strip()
    password = env.get("SPLUNK_PASSWORD", "")
    if username and password:
        return {"Accept": "application/json"}, (username, password)
    raise RuntimeError("set SPLUNK_TOKEN or SPLUNK_USERNAME/SPLUNK_PASSWORD")


def _find_hec_token(url: str, env: dict[str, str], *, verify: bool) -> str:
    configured = env.get("SPLUNK_HEC_TOKEN", "").strip()
    if configured:
        return configured
    headers, auth = _auth(env)
    response = requests.get(
        url.rstrip("/") + "/servicesNS/nobody/splunk_httpinput/data/inputs/http",
        headers=headers,
        auth=auth,
        params={"output_mode": "json"},
        verify=verify,
        timeout=30,
    )
    if response.status_code >= 400:
        raise RuntimeError(
            f"could not discover a HEC token ({response.status_code}); set SPLUNK_HEC_TOKEN"
        )
    for entry in response.json().get("entry", []):
        content = entry.get("content", {})
        token = content.get("token")
        if not content.get("disabled") and isinstance(token, str) and len(token) > 10:
            return token
    raise RuntimeError("no enabled HEC token was found; set SPLUNK_HEC_TOKEN")


def _search(
    url: str,
    search: str,
    *,
    env: dict[str, str],
    verify: bool,
    earliest: str = "-24h",
) -> list[dict[str, Any]]:
    headers, auth = _auth(env)
    try:
        response = requests.post(
            url.rstrip("/") + "/services/search/jobs/export",
            headers=headers,
            auth=auth,
            data={
                "search": search,
                "output_mode": "json",
                "earliest_time": earliest,
                "latest_time": "now",
            },
            verify=verify,
            timeout=120,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"Splunk search request failed: {exc}") from exc
    if response.status_code >= 400:
        raise RuntimeError(f"Splunk search failed ({response.status_code}): {response.text[:500]}")
    rows: list[dict[str, Any]] = []
    for line in response.text.splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        if isinstance(item, dict) and isinstance(item.get("result"), dict):
            rows.append(item["result"])
    return rows


def _hec_send(url: str, token: str, records: list[dict[str, Any]], *, verify: bool) -> None:
    if not records:
        return
    payload = "\n".join(json.dumps(record, ensure_ascii=False) for record in records) + "\n"
    try:
        response = requests.post(
            url.rstrip("/") + "/services/collector/event",
            headers={"Authorization": f"Splunk {token}", "Content-Type": "application/json"},
            data=payload.encode("utf-8"),
            verify=verify,
            timeout=120,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"HEC request failed: {exc}") from exc
    try:
        payload_json = response.json()
    except Exception as exc:  # pragma: no cover - defensive
        raise RuntimeError(f"HEC returned non-JSON ({response.status_code}): {response.text[:300]}") from exc
    if response.status_code != 200 or payload_json.get("code") != 0:
        raise RuntimeError(f"HEC rejected events ({response.status_code}): {payload_json}")


def _ensure_index(url: str, index: str, *, env: dict[str, str], verify: bool) -> None:
    headers, auth = _auth(env)
    check = requests.get(
        f"{url.rstrip('/')}/services/data/indexes/{index}",
        headers=headers,
        auth=auth,
        params={"output_mode": "json"},
        verify=verify,
        timeout=30,
    )
    if check.status_code == 200:
        return
    if check.status_code != 404:
        raise RuntimeError(f"could not check index {index}: {check.status_code} {check.text[:300]}")
    created = requests.post(
        f"{url.rstrip('/')}/services/data/indexes",
        headers=headers,
        auth=auth,
        data={"name": index, "datatype": "event"},
        verify=verify,
        timeout=60,
    )
    if created.status_code >= 400:
        raise RuntimeError(
            f"could not create index {index}: {created.status_code} {created.text[:300]}"
        )


def _wait_for_events(
    url: str,
    index: str,
    run_id: str,
    expected: int,
    *,
    env: dict[str, str],
    verify: bool,
    timeout: int,
) -> int:
    deadline = time.monotonic() + timeout
    last = 0
    while time.monotonic() < deadline:
        rows = _search(
            url,
            f'search index={index} detops_run="{run_id}" | stats count as events',
            env=env,
            verify=verify,
            earliest="-1h",
        )
        count = int(rows[-1].get("events", 0)) if rows else 0
        last = count
        if count >= expected:
            return count
        time.sleep(5)
    raise RuntimeError(f"only {last}/{expected} fixture events became searchable within {timeout}s")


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
        else:
            if matched:
                failures.append(f"{case.name}: expected no_match, matched {len(matched)} event(s)")
    return not failures, failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live-validate compiled Splunk queries with fixtures.")
    parser.add_argument("--url", default=os.environ.get("SPLUNK_URL", "https://127.0.0.1:18089"))
    parser.add_argument("--hec-url", default=os.environ.get("SPLUNK_HEC_URL", "https://127.0.0.1:18088"))
    parser.add_argument("--index", default=os.environ.get("SPLUNK_INDEX", "security"))
    parser.add_argument("--create-index", action="store_true", help="create the index if it is missing")
    parser.add_argument("--timeout", type=int, default=180, help="seconds to wait for events")
    parser.add_argument("--keep-run", action="store_true", help="print the run ID for follow-up queries")
    args = parser.parse_args(argv)

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    env = {key: value for key, value in os.environ.items() if value}
    verify = not _truthy(env.get("SPLUNK_INSECURE"))
    try:
        hec_token = _find_hec_token(args.url, env, verify=verify)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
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
        print("error: build/compile/manifest.json missing; run 'detops compile' first", file=sys.stderr)
        return 2
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = manifest.get("targets", {}).get("splunk")
    if not isinstance(target, dict):
        print("error: compiled manifest has no splunk target", file=sys.stderr)
        return 2

    if args.create_index:
        _ensure_index(args.url, args.index, env=env, verify=verify)

    run_id = uuid.uuid4().hex[:10]
    records, cases_by_rule = _prepare_events(
        config,
        rules,
        tests,
        sources,
        _field_map(ROOT),
        run_id,
        args.index,
        int(time.time()) - 60,
    )
    print(f"Prepared {len(records)} fixture event(s) for run {run_id}; sending to HEC...")
    _hec_send(args.hec_url, hec_token, records, verify=verify)
    count = _wait_for_events(
        args.url,
        args.index,
        run_id,
        len(records),
        env=env,
        verify=verify,
        timeout=args.timeout,
    )
    print(f"Indexed {count}/{len(records)} fixture event(s) in index {args.index}.")

    failures = 0
    for entry in target.get("rules", []):
        if entry.get("status") != "compiled":
            continue
        rule_rel = entry["path"]
        rule_cases = cases_by_rule.get(rule_rel, [])
        title = entry.get("title") or rule_rel
        if not rule_cases:
            print(f"FAIL {title}: no fixture cases were prepared")
            failures += 1
            continue
        query = str(entry["query"]).strip()
        if query.lower().startswith("search "):
            query = query[7:]
        wrapped = (
            f"search {query} | search detops_run=\"{run_id}\" "
            f"detops_rule=\"{rule_rel}\" | fields detops_test_id"
        )
        try:
            rows = _search(args.url, wrapped, env=env, verify=verify, earliest="-1h")
        except RuntimeError as exc:
            print(f"FAIL {title}: {exc}")
            failures += 1
            continue
        returned = {row.get("detops_test_id") for row in rows if row.get("detops_test_id")}
        ok, rule_failures = _evaluate_rule(rule_cases, returned)
        if ok:
            print(f"PASS {title} ({len(returned)} fixture hit(s))")
        else:
            failures += 1
            print(f"FAIL {title}: " + "; ".join(rule_failures))
    if args.keep_run:
        print(f"RUN_ID={run_id}")
    print(f"{len([e for e in target.get('rules', []) if e.get('status') == 'compiled']) - failures} rule(s) passed, {failures} failed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Live-validate the compiled Wazuh 4.x rules against fixture events.

The harness sends each fixture to the Wazuh manager API's logtest endpoint and checks
whether the final rule is one of the IDs compiled for that Sigma rule. The compiled Wazuh rules
are field-scoped (Sysmon provider/event ID and AWS integration/CloudTrail) rather than tied to a
parent rule chain, so the same generic-JSON fixtures exercise them without changing any built-in
Wazuh ruleset files.

Environment:
  WAZUH_URL (default: https://127.0.0.1:15500)
  WAZUH_USERNAME, WAZUH_PASSWORD
  WAZUH_INSECURE=true for the self-signed laboratory API
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import requests
import urllib3

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "detops" / "src"))

from detops.config import load_config  # noqa: E402
from detops.healthspec import load_sources  # noqa: E402
from detops.rules import load_rules  # noqa: E402
from detops.testcases import TestFile, load_tests  # noqa: E402

WINDOWS_PROCESS_MAP = {
    "Image": "image",
    "ParentImage": "parentImage",
    "CommandLine": "commandLine",
    "ParentCommandLine": "parentCommandLine",
    "OriginalFileName": "originalFileName",
    "User": "user",
    "CurrentDirectory": "currentDirectory",
    "Hashes": "hashes",
}

WINDOWS_REGISTRY_MAP = {
    "TargetObject": "targetObject",
    "Details": "details",
    "EventType": "eventType",
    "User": "user",
}

PARENT_FALLBACK = {
    "windows_process_creation": r"C:\Windows\explorer.exe",
}


def _truthy(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _authenticate(
    session: requests.Session,
    base: str,
    username: str,
    password: str,
    verify: bool,
    timeout: int,
) -> str:
    deadline = time.monotonic() + timeout
    last_error = ""
    while time.monotonic() < deadline:
        try:
            response = session.get(
                f"{base}/security/user/authenticate",
                auth=(username, password),
                verify=verify,
                timeout=15,
            )
        except requests.RequestException as exc:
            last_error = str(exc)
        else:
            if response.status_code == 200:
                token = (response.json().get("data") or {}).get("token")
                if token:
                    return str(token)
                last_error = "authentication returned no token"
            else:
                last_error = f"HTTP {response.status_code}: {response.text[:200]}"
        time.sleep(2)
    raise RuntimeError(
        f"could not authenticate to Wazuh within {timeout}s: {last_error}"
    )


def _windows_event(
    source_name: str,
    native: dict[str, Any],
    *,
    event_id: int,
) -> dict[str, Any]:
    mapping = (
        WINDOWS_PROCESS_MAP
        if source_name == "windows_process_creation"
        else WINDOWS_REGISTRY_MAP
    )
    eventdata = {
        target: str(native[field])
        for field, target in mapping.items()
        if field in native
    }
    if event_id == 1:
        if "originalFileName" not in eventdata and eventdata.get("image"):
            eventdata["originalFileName"] = _basename(eventdata["image"])
        if "parentImage" not in eventdata:
            fallback = PARENT_FALLBACK.get(source_name)
            if fallback:
                eventdata["parentImage"] = fallback
    return {
        "win": {
            "system": {
                "providerName": "Microsoft-Windows-Sysmon",
                "eventID": str(event_id),
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "computer": "DETOPS-LAB",
            },
            "eventdata": eventdata,
        }
    }


def _aws_event(native: dict[str, Any]) -> dict[str, Any]:
    aws = copy.deepcopy(native)
    aws["source"] = "cloudtrail"
    return {"integration": "aws", "aws": aws}


def _event_for(source_name: str, native: dict[str, Any]) -> tuple[dict[str, Any], str]:
    if source_name == "windows_process_creation":
        return _windows_event(source_name, native, event_id=1), "EventChannel"
    if source_name == "windows_registry_set":
        return _windows_event(source_name, native, event_id=13), "EventChannel"
    if source_name == "aws_cloudtrail":
        return _aws_event(native), "stdin"
    raise RuntimeError(f"Wazuh target has no fixture adapter for source {source_name}")


def _rule_ids(entry: dict[str, Any]) -> set[int]:
    query = str(entry.get("query") or "").strip()
    if not query:
        return set()
    root = ET.fromstring(query)
    return {int(rule.get("id")) for rule in root.findall(".//rule")}


def _logtest(
    session: requests.Session,
    base: str,
    headers: dict[str, str],
    event: dict[str, Any],
    location: str,
    verify: bool,
) -> tuple[int | None, str]:
    response = session.put(
        f"{base}/logtest",
        headers=headers,
        json={
            "event": json.dumps(event, separators=(",", ":")),
            "log_format": "json",
            "location": location,
        },
        verify=verify,
        timeout=30,
    )
    if response.status_code != 200:
        raise RuntimeError(
            f"logtest failed ({response.status_code}): {response.text[:500]}"
        )
    output = (response.json().get("data") or {}).get("output") or {}
    rule = output.get("rule") or {}
    rule_id = rule.get("id")
    return (int(rule_id) if rule_id is not None else None), str(
        rule.get("description") or ""
    )


def _case_matches(
    session: requests.Session,
    base: str,
    headers: dict[str, str],
    verify: bool,
    source_name: str,
    custom_ids: set[int],
    events: list[dict[str, Any]],
) -> list[tuple[bool, int | None, str]]:
    matched: list[tuple[bool, int | None, str]] = []
    for raw_event in events:
        event, location = _event_for(source_name, raw_event)
        final_id, description = _logtest(
            session, base, headers, event, location, verify
        )
        matched.append((final_id in custom_ids, final_id, description))
    return matched


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Live-validate compiled Wazuh rules with fixtures."
    )
    parser.add_argument(
        "--url", default=os.environ.get("WAZUH_URL", "https://127.0.0.1:15500")
    )
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args(argv)

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    env = {key: value for key, value in os.environ.items() if value}
    base = args.url.rstrip("/")
    verify = not _truthy(env.get("WAZUH_INSECURE"))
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
    target = manifest.get("targets", {}).get("wazuh")
    if not isinstance(target, dict):
        print("error: compiled manifest has no wazuh target", file=sys.stderr)
        return 2

    source_by_rule = {
        rule.rel_path: source.name
        for rule in rules
        for source in sources.values()
        if source.matches_rule(rule.rel_path)
    }
    tests_by_rule: dict[str, list[TestFile]] = {}
    for test in tests:
        tests_by_rule.setdefault(test.rule_rel_path, []).append(test)

    session = requests.Session()
    username = env.get("WAZUH_USERNAME", "")
    password = env.get("WAZUH_PASSWORD", "")
    if not username or not password:
        print("error: set WAZUH_USERNAME and WAZUH_PASSWORD", file=sys.stderr)
        return 2
    try:
        token = _authenticate(session, base, username, password, verify, args.timeout)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    failures = 0
    compiled = [
        entry for entry in target.get("rules", []) if entry.get("status") == "compiled"
    ]
    for entry in compiled:
        rule_rel = entry["path"]
        title = entry.get("title") or rule_rel
        source_name = source_by_rule.get(rule_rel)
        if source_name is None:
            print(f"FAIL {title}: no health source mapping")
            failures += 1
            continue
        custom_ids = _rule_ids(entry)
        if not custom_ids:
            print(f"FAIL {title}: no Wazuh rule IDs in the compiled query")
            failures += 1
            continue
        rule_failures: list[str] = []
        for test in tests_by_rule.get(rule_rel, []):
            for case in test.cases:
                try:
                    matched = _case_matches(
                        session,
                        base,
                        headers,
                        verify,
                        source_name,
                        custom_ids,
                        case.events,
                    )
                except Exception as exc:
                    rule_failures.append(f"{case.name}: {exc}")
                    continue
                flags = [item[0] for item in matched]
                final_rules = ", ".join(
                    f"{rule_id}:{description}"
                    for _, rule_id, description in matched
                    if rule_id is not None
                )
                if case.expect == "match":
                    ok = all(flags) if case.match_all else any(flags)
                    if not ok:
                        rule_failures.append(
                            f"{case.name}: expected match, matched {sum(flags)}/{len(flags)} "
                            f"(final rules: {final_rules or 'none'})"
                        )
                elif any(flags):
                    rule_failures.append(
                        f"{case.name}: expected no_match, matched {sum(flags)} event(s) "
                        f"(final rules: {final_rules or 'none'})"
                    )
        if rule_failures:
            failures += 1
            print(f"FAIL {title}: " + "; ".join(rule_failures))
        else:
            print(f"PASS {title}")
    print(f"{len(compiled) - failures} rule(s) passed, {failures} failed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

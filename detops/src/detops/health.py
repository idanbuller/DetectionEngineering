"""Offline and live detection health checks."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .config import Config
from .healthprobe import (
    HealthProbeError,
    SourceProbe,
    flatten_mapping,
    probe_source,
    value_type,
)
from .healthspec import HealthSpecError, SourceSpec, TargetFields, load_catalog, load_sources
from .rules import Rule, load_rules
from .testcases import TestFile, load_tests

DURATION_RE = re.compile(r"(\d+)([smhdw])")
UNRENDERED_RE = re.compile(r"\{\{|\}\}|\$\{|%\{|<%")
STATE_VERSION = 1


class HealthError(RuntimeError):
    """Raised when health configuration or state cannot be used."""


@dataclass(frozen=True)
class HealthInputs:
    rules: list[Rule]
    tests: list[TestFile]
    sources: dict[str, SourceSpec]
    catalog: list[dict[str, Any]]
    rule_to_source: dict[str, str]


def parse_duration(value: str) -> int:
    """Parse durations such as 30m, 24h or 7d into seconds."""

    if not isinstance(value, str):
        raise HealthError(f"duration must be a string, got {type(value).__name__}")
    seconds = 0
    position = 0
    for match in DURATION_RE.finditer(value):
        if match.start() != position:
            raise HealthError(f"invalid duration: {value}")
        amount = int(match.group(1))
        seconds += amount * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[match.group(2)]
        position = match.end()
    if position != len(value) or position == 0:
        raise HealthError(f"invalid duration: {value}")
    return seconds


def _state_default() -> dict[str, Any]:
    return {"schema_version": STATE_VERSION, "targets": {}}


def load_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return _state_default()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HealthError(f"could not read health state {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
        raise HealthError(f"health state {path} has an unexpected shape")
    return data


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _now_iso(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def _clean(value: Any) -> Any:
    if isinstance(value, dt.datetime):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(key): _clean(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(item) for item in value]
    return value


def _result(
    checks: dict[str, dict[str, Any]],
    check_id: str,
    status: str,
    message: str,
    *,
    target: str | None = None,
    source: str | None = None,
    observed: Any = None,
    expected: Any = None,
) -> dict[str, Any]:
    meta = checks.get(check_id, {})
    return {
        "id": check_id,
        "title": meta.get("title", check_id),
        "group": meta.get("group", "Uncatalogued"),
        "area": meta.get("area", ""),
        "status": status,
        "message": message,
        "target": target,
        "source": source,
        "observed": _clean(observed),
        "expected": _clean(expected),
    }


def _check_map(catalog: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {check["id"]: check for check in catalog}


def _load_inputs(config: Config) -> HealthInputs:
    try:
        sources = load_sources(config.health.sources_path(config.root))
        catalog = load_catalog(config.root / "health" / "catalog.yml")
    except HealthSpecError as exc:
        raise HealthError(str(exc)) from exc
    rules, rule_errors = load_rules(config.rules_dir)
    if rule_errors:
        raise HealthError(
            "cannot load rules: " + "; ".join(f"{path}: {message}" for path, message in rule_errors)
        )
    tests, test_errors = load_tests(config.tests_dir)
    if test_errors:
        raise HealthError(
            "cannot load tests: " + "; ".join(f"{path}: {message}" for path, message in test_errors)
        )
    rule_to_source: dict[str, str] = {}
    for rule in rules:
        matched = [source.name for source in sources.values() if source.matches_rule(rule.rel_path)]
        if len(matched) == 1:
            rule_to_source[rule.rel_path] = matched[0]
    return HealthInputs(
        rules=rules,
        tests=tests,
        sources=sources,
        catalog=catalog,
        rule_to_source=rule_to_source,
    )


def _type_matches(value: Any, expected: str) -> bool:
    return value_type(value) == expected


def _fixture_contract_results(
    inputs: HealthInputs, config: Config, checks: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    known_rules = {rule.rel_path for rule in inputs.rules}
    for rule in inputs.rules:
        matched = [
            source.name for source in inputs.sources.values() if source.matches_rule(rule.rel_path)
        ]
        if not matched:
            results.append(
                _result(
                    checks,
                    "schema_contract",
                    "fail",
                    f"rule {rule.rel_path} is not mapped to any health source",
                    source=None,
                )
            )
        elif len(matched) > 1:
            results.append(
                _result(
                    checks,
                    "schema_contract",
                    "fail",
                    f"rule {rule.rel_path} matches multiple health sources: {', '.join(matched)}",
                    source=None,
                )
            )
    for test in inputs.tests:
        if test.rule_rel_path not in known_rules:
            results.append(
                _result(
                    checks,
                    "schema_contract",
                    "fail",
                    f"test {test.rel_path} references missing rule {test.rule_rel_path}",
                    source=None,
                )
            )

    events_by_source: dict[str, list[dict[str, Any]]] = {name: [] for name in inputs.sources}
    for test in inputs.tests:
        source_name = inputs.rule_to_source.get(test.rule_rel_path)
        if source_name is None:
            continue
        for case in test.cases:
            for event in case.events:
                events_by_source[source_name].append(flatten_mapping(event))

    for source in inputs.sources.values():
        events = events_by_source[source.name]
        issues: list[str] = []
        for field, expected_type in source.fixture_contract.items():
            values = [event[field] for event in events if field in event]
            if not values:
                issues.append(
                    f"required fixture field '{field}' ({expected_type}) is never exercised"
                )
                continue
            bad_types = sorted(
                {value_type(value) for value in values if not _type_matches(value, expected_type)}
            )
            if bad_types:
                issues.append(
                    f"fixture field '{field}' expected {expected_type}, "
                    f"observed {', '.join(bad_types)}"
                )
        if not events:
            issues.append("no fixture events are mapped to this source")
        results.append(
            _result(
                checks,
                "schema_contract",
                "fail" if issues else "pass",
                "; ".join(issues)
                if issues
                else (
                    f"{len(events)} fixture event(s) satisfy "
                    f"{len(source.fixture_contract)} required field(s)"
                ),
                source=source.name,
                observed={"events": len(events)},
            )
        )
    return results


def _read_manifest(config: Config) -> tuple[dict[str, Any] | None, str | None]:
    path = config.build_dir / "compile" / "manifest.json"
    if not path.is_file():
        return None, f"compiled manifest not found: {path}. Run 'detops compile' first."
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"could not read compiled manifest {path}: {exc}"
    if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
        return None, f"compiled manifest {path} has an unexpected shape"
    return data, None


def _build_path(config: Config, rel: str) -> Path | None:
    root = config.build_dir.resolve()
    candidate = (config.build_dir / rel).resolve()
    if candidate != root and root not in candidate.parents:
        return None
    return candidate


def _offline_target_results(
    config: Config,
    manifest: dict[str, Any] | None,
    target_names: list[str] | None,
    checks: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if manifest is None:
        return results
    selected = target_names or list(config.targets)
    for name in selected:
        if name not in config.targets:
            results.append(
                _result(checks, "meta_health", "fail", "unknown target requested", target=name)
            )
            continue
        target = manifest["targets"].get(name)
        if not isinstance(target, dict):
            results.append(
                _result(
                    checks,
                    "meta_health",
                    "fail",
                    "target is not present in the compiled manifest; run 'detops compile'",
                    target=name,
                )
            )
            continue
        counts = target.get("counts", {})
        target_error = target.get("error")
        failed = counts.get("failed", 0)
        if target_error or failed:
            message = target_error or f"{failed} rule(s) failed to compile"
            results.append(_result(checks, "bad_requests", "fail", message, target=name))
        else:
            results.append(
                _result(
                    checks,
                    "bad_requests",
                    "pass",
                    f"{counts.get('compiled', 0)} rule(s) compiled with no failures",
                    target=name,
                )
            )

        meta_issues: list[str] = []
        if counts.get("compiled", 0) == 0:
            meta_issues.append("no rules compiled for this target")
        entries = target.get("rules", [])
        for entry in entries:
            if entry.get("status") != "compiled":
                continue
            query_file = entry.get("query_file")
            if not isinstance(query_file, str) or not query_file:
                meta_issues.append(f"{entry.get('path')}: compiled rule has no query file")
                continue
            path = _build_path(config, query_file)
            if path is None or not path.is_file():
                meta_issues.append(f"{entry.get('path')}: query file missing ({query_file})")
        for artifact in target.get("artifacts", []):
            path = _build_path(config, artifact)
            if path is None or not path.is_file():
                meta_issues.append(f"artifact missing: {artifact}")
        results.append(
            _result(
                checks,
                "meta_health",
                "fail" if meta_issues else "pass",
                "; ".join(meta_issues)
                if meta_issues
                else f"{counts.get('compiled', 0)} compiled query file(s) and "
                f"{len(target.get('artifacts', []))} native artifact(s) present",
                target=name,
            )
        )

        rendered_hits: list[str] = []
        for entry in entries:
            query = entry.get("query")
            if isinstance(query, str) and UNRENDERED_RE.search(query):
                rendered_hits.append(str(entry.get("path") or entry.get("id")))
        results.append(
            _result(
                checks,
                "unrendered_tokens",
                "fail" if rendered_hits else "pass",
                "unrendered template tokens in: " + ", ".join(rendered_hits)
                if rendered_hits
                else "no unresolved template tokens in compiled queries",
                target=name,
            )
        )
        enabled = bool(target.get("enabled", config.targets[name].enabled))
        results.append(
            _result(
                checks,
                "disabled",
                "pass" if enabled else "info",
                "target enabled=true"
                if enabled
                else "target enabled=false; deployment will leave rules disabled",
                target=name,
                observed={"enabled": enabled},
            )
        )
    return results


def _source_state(state: dict[str, Any], target: str, source: str) -> dict[str, Any]:
    targets = state.setdefault("targets", {})
    target_state = targets.setdefault(target, {})
    sources = target_state.setdefault("sources", {})
    return sources.setdefault(source, {})


def _schema_drift_results(
    checks: dict[str, dict[str, Any]],
    target_name: str,
    source: SourceSpec,
    fields: TargetFields,
    probe: SourceProbe,
    source_state: dict[str, Any],
    *,
    now: dt.datetime,
    threshold: int,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    schema_state: dict[str, Any] = source_state.setdefault("schema", {})
    now_text = _now_iso(now)
    for field, expected_type in fields.required.items():
        present = probe.required_present.get(field, 0)
        observed_type = probe.observed_types.get(field)
        problem: str | None = None
        if probe.events > 0 and present == 0:
            problem = "missing"
        elif present > 0 and observed_type is not None and observed_type != expected_type:
            problem = "type_mismatch"
        record = schema_state.get(field)
        if problem is None:
            if record:
                results.append(
                    _result(
                        checks,
                        "resolved_drift",
                        "info",
                        f"field '{field}' is healthy again ({record.get('kind')} drift resolved)",
                        target=target_name,
                        source=source.name,
                    )
                )
                schema_state.pop(field, None)
            continue
        message_tail = f"field '{field}' is {problem.replace('_', ' ')} (expected {expected_type})"
        if record and record.get("state") == "open":
            record["streak"] = int(record.get("streak", threshold)) + 1
            record["kind"] = problem
            record["last_checked"] = now_text
            results.append(
                _result(
                    checks,
                    "open_drift",
                    "fail",
                    f"{message_tail}; open for {record['streak']} consecutive run(s)",
                    target=target_name,
                    source=source.name,
                    observed={"present": present, "observed_type": observed_type},
                    expected={"type": expected_type},
                )
            )
            continue
        prior_streak = (
            int(record.get("streak", 0)) if record and record.get("kind") == problem else 0
        )
        streak = prior_streak + 1
        since = (
            record.get("since", now_text) if record and record.get("kind") == problem else now_text
        )
        if streak >= threshold:
            schema_state[field] = {
                "state": "open",
                "kind": problem,
                "streak": streak,
                "since": since,
                "last_checked": now_text,
            }
            results.append(
                _result(
                    checks,
                    "new_drift",
                    "fail",
                    f"{message_tail}; reached {streak}/{threshold} consecutive run(s), now open",
                    target=target_name,
                    source=source.name,
                    observed={"present": present, "observed_type": observed_type},
                    expected={"type": expected_type},
                )
            )
        else:
            schema_state[field] = {
                "state": "pending",
                "kind": problem,
                "streak": streak,
                "since": since,
                "last_checked": now_text,
            }
            results.append(
                _result(
                    checks,
                    "silent",
                    "info",
                    f"{message_tail}; pending {streak}/{threshold} consecutive run(s)",
                    target=target_name,
                    source=source.name,
                    observed={"present": present, "observed_type": observed_type},
                    expected={"type": expected_type},
                )
            )
    return results


def _live_target_results(
    config: Config,
    inputs: HealthInputs,
    target_names: list[str] | None,
    *,
    env: Mapping[str, str],
    session: Any | None,
    state: dict[str, Any],
    checks: dict[str, dict[str, Any]],
    now: dt.datetime,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    selected = target_names or list(config.targets)
    max_latency = parse_duration(config.health.max_ingestion_latency)
    schema_threshold = config.health.schema_drift_runs
    for name in selected:
        target = config.targets.get(name)
        if target is None:
            results.append(
                _result(checks, "bad_requests", "fail", "unknown target requested", target=name)
            )
            continue
        backend = target.backend
        if backend not in {"splunk", "eql", "lucene", "esql", "elasticsearch"}:
            results.append(
                _result(
                    checks,
                    "meta_health",
                    "info",
                    f"no live health adapter for backend '{backend}'; target skipped",
                    target=name,
                )
            )
            continue
        if backend == "splunk":
            missing = []
            if not env.get("SPLUNK_URL"):
                missing.append("SPLUNK_URL")
            has_token = bool(env.get("SPLUNK_TOKEN"))
            has_basic = bool(env.get("SPLUNK_USERNAME") and env.get("SPLUNK_PASSWORD"))
            if not has_token and not has_basic:
                missing.append("SPLUNK_TOKEN or SPLUNK_USERNAME/SPLUNK_PASSWORD")
        else:
            missing = [var for var in ("ELASTIC_URL",) if not env.get(var)]
        if missing:
            results.append(
                _result(
                    checks,
                    "bad_requests",
                    "fail",
                    "missing live health environment: " + ", ".join(missing),
                    target=name,
                )
            )
            continue
        for source in inputs.sources.values():
            fields = source.target_fields(backend)
            if fields is None:
                continue
            active_rules = [
                rule
                for rule in inputs.rules
                if inputs.rule_to_source.get(rule.rel_path) == source.name
                and target.exclusion_for(rule.rel_path) is None
            ]
            if not active_rules:
                continue
            try:
                probe = probe_source(
                    source,
                    backend,
                    fields,
                    env=env,
                    session=session,
                    window=config.health.window,
                    sample_size=config.health.sample_size,
                )
            except HealthProbeError as exc:
                check_id = "index_health" if exc.code == "index_not_found" else "bad_requests"
                results.append(
                    _result(
                        checks,
                        check_id,
                        "fail",
                        str(exc),
                        target=name,
                        source=source.name,
                    )
                )
                continue

            source_state = _source_state(state, name, source.name)
            if probe.events >= config.health.min_events:
                results.append(
                    _result(
                        checks,
                        "log_coverage",
                        "pass",
                        f"{probe.events} event(s) in the health window",
                        target=name,
                        source=source.name,
                        observed={"events": probe.events},
                        expected={"min_events": config.health.min_events},
                    )
                )
            else:
                results.append(
                    _result(
                        checks,
                        "log_coverage",
                        "fail",
                        f"only {probe.events} event(s) in {config.health.window}; "
                        f"minimum is {config.health.min_events}",
                        target=name,
                        source=source.name,
                        observed={"events": probe.events},
                        expected={"min_events": config.health.min_events},
                    )
                )
            if probe.events > 0:
                if probe.latest_timestamp is None:
                    results.append(
                        _result(
                            checks,
                            "ingestion_latency",
                            "fail",
                            "latest event timestamp is missing from the probe result",
                            target=name,
                            source=source.name,
                        )
                    )
                else:
                    age = (now - probe.latest_timestamp).total_seconds()
                    if age <= max_latency:
                        results.append(
                            _result(
                                checks,
                                "ingestion_latency",
                                "pass",
                                f"latest event is {int(age)}s old "
                                f"(limit {config.health.max_ingestion_latency})",
                                target=name,
                                source=source.name,
                                observed={"age_seconds": int(age)},
                                expected={"max_age_seconds": max_latency},
                            )
                        )
                    else:
                        results.append(
                            _result(
                                checks,
                                "ingestion_latency",
                                "fail",
                                f"latest event is {int(age)}s old "
                                f"(limit {config.health.max_ingestion_latency})",
                                target=name,
                                source=source.name,
                                observed={"age_seconds": int(age)},
                                expected={"max_age_seconds": max_latency},
                            )
                        )
                below: list[tuple[str, float]] = []
                for field, count in probe.required_present.items():
                    ratio = count / probe.events
                    if ratio < config.health.required_field_threshold:
                        below.append((field, ratio))
                if below:
                    worst_field, worst_ratio = min(below, key=lambda item: item[1])
                    results.append(
                        _result(
                            checks,
                            "parser_field_dead",
                            "fail",
                            f"{len(below)} required field(s) below "
                            f"{config.health.required_field_threshold:.0%} coverage; worst is "
                            f"'{worst_field}' at {worst_ratio:.1%}",
                            target=name,
                            source=source.name,
                            observed={field: round(ratio, 4) for field, ratio in below},
                            expected={"minimum_presence": config.health.required_field_threshold},
                        )
                    )
                else:
                    results.append(
                        _result(
                            checks,
                            "parser_field_dead",
                            "pass",
                            f"{len(probe.required_present)} required field(s) above "
                            "coverage threshold",
                            target=name,
                            source=source.name,
                        )
                    )
                if probe.future_events > config.health.max_future_events:
                    results.append(
                        _result(
                            checks,
                            "future_timestamps",
                            "fail",
                            f"{probe.future_events} future-dated event(s); maximum allowed is "
                            f"{config.health.max_future_events}",
                            target=name,
                            source=source.name,
                            observed={"future_events": probe.future_events},
                            expected={"max_future_events": config.health.max_future_events},
                        )
                    )
                else:
                    results.append(
                        _result(
                            checks,
                            "future_timestamps",
                            "pass",
                            f"{probe.future_events} future-dated event(s), within allowance",
                            target=name,
                            source=source.name,
                        )
                    )
                if fields.host:
                    if probe.hosts >= config.health.min_hosts:
                        results.append(
                            _result(
                                checks,
                                "host_coverage",
                                "pass",
                                f"{probe.hosts} host(s) reported, "
                                f"minimum is {config.health.min_hosts}",
                                target=name,
                                source=source.name,
                                observed={"hosts": probe.hosts},
                                expected={"min_hosts": config.health.min_hosts},
                            )
                        )
                    else:
                        results.append(
                            _result(
                                checks,
                                "host_coverage",
                                "fail",
                                f"{probe.hosts} host(s) reported, "
                                f"minimum is {config.health.min_hosts}",
                                target=name,
                                source=source.name,
                                observed={"hosts": probe.hosts},
                                expected={"min_hosts": config.health.min_hosts},
                            )
                        )
                if fields.expected_eventcodes:
                    observed_codes = {str(code) for code in probe.eventcodes}
                    missing_codes = [
                        code for code in fields.expected_eventcodes if code not in observed_codes
                    ]
                    if missing_codes:
                        results.append(
                            _result(
                                checks,
                                "eventcode_coverage",
                                "fail",
                                "expected event code(s) missing: " + ", ".join(missing_codes),
                                target=name,
                                source=source.name,
                                observed={"eventcodes": sorted(observed_codes)},
                                expected={"eventcodes": list(fields.expected_eventcodes)},
                            )
                        )
                    else:
                        results.append(
                            _result(
                                checks,
                                "eventcode_coverage",
                                "pass",
                                "all expected event codes are present",
                                target=name,
                                source=source.name,
                            )
                        )
            previous_volume = source_state.get("last_volume")
            if probe.events > 0:
                source_state["last_volume"] = probe.events
                source_state["last_run"] = _now_iso(now)
                if not isinstance(previous_volume, int):
                    results.append(
                        _result(
                            checks,
                            "volume_trend",
                            "info",
                            f"no previous baseline; recorded {probe.events} event(s)",
                            target=name,
                            source=source.name,
                            observed={"events": probe.events},
                        )
                    )
                elif previous_volume > 0:
                    change = round((probe.events - previous_volume) / previous_volume * 100, 1)
                    if change <= -config.health.volume_drop_percent:
                        results.append(
                            _result(
                                checks,
                                "volume_trend",
                                "fail",
                                f"volume dropped {abs(change)}% versus the previous run "
                                f"({previous_volume} -> {probe.events})",
                                target=name,
                                source=source.name,
                                observed={
                                    "events": probe.events,
                                    "previous": previous_volume,
                                    "change_percent": change,
                                },
                                expected={"max_drop_percent": config.health.volume_drop_percent},
                            )
                        )
                    elif change >= config.health.volume_spike_percent:
                        results.append(
                            _result(
                                checks,
                                "volume_trend",
                                "warn",
                                f"volume rose {change}% versus the previous run "
                                f"({previous_volume} -> {probe.events})",
                                target=name,
                                source=source.name,
                                observed={
                                    "events": probe.events,
                                    "previous": previous_volume,
                                    "change_percent": change,
                                },
                                expected={"max_spike_percent": config.health.volume_spike_percent},
                            )
                        )
                    else:
                        results.append(
                            _result(
                                checks,
                                "volume_trend",
                                "pass",
                                f"volume changed {change}% versus the previous run",
                                target=name,
                                source=source.name,
                            )
                        )
                else:
                    results.append(
                        _result(
                            checks,
                            "volume_trend",
                            "info",
                            "previous baseline was zero; no trend comparison",
                            target=name,
                            source=source.name,
                        )
                    )
            results.append(
                _result(
                    checks,
                    "today_sample",
                    "pass" if probe.sample_size > 0 else "fail",
                    f"sample contains {probe.sample_size} event(s)"
                    if probe.sample_size > 0
                    else "no recent event sample was returned",
                    target=name,
                    source=source.name,
                    observed={"sample_size": probe.sample_size},
                    expected={"minimum_sample": 1},
                )
            )
            if probe.events > 0:
                results.extend(
                    _schema_drift_results(
                        checks,
                        name,
                        source,
                        fields,
                        probe,
                        source_state,
                        now=now,
                        threshold=schema_threshold,
                    )
                )
    return results


def _catalog_summary(catalog: list[dict[str, Any]]) -> dict[str, Any]:
    by_implementation: dict[str, int] = {}
    by_group: dict[str, dict[str, int]] = {}
    for check in catalog:
        implementation = check.get("implementation", "cataloged")
        by_implementation[implementation] = by_implementation.get(implementation, 0) + 1
        group = check.get("group", "Other")
        group_counts = by_group.setdefault(group, {"implemented": 0, "covered": 0, "cataloged": 0})
        group_counts[implementation] = group_counts.get(implementation, 0) + 1
    return {"total": len(catalog), "by_implementation": by_implementation, "by_group": by_group}


def run_health(
    config: Config,
    *,
    live: bool = False,
    target_names: list[str] | None = None,
    env: Mapping[str, str] | None = None,
    session: Any | None = None,
    state_path: Path | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    environment = env if env is not None else os.environ
    current = now or dt.datetime.now(dt.timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=dt.timezone.utc)
    inputs = _load_inputs(config)
    checks = _check_map(inputs.catalog)
    results: list[dict[str, Any]] = []
    results.extend(_fixture_contract_results(inputs, config, checks))

    manifest, manifest_error = _read_manifest(config)
    if manifest is None:
        results.append(
            _result(checks, "meta_health", "fail", manifest_error or "manifest unavailable")
        )
    else:
        results.extend(_offline_target_results(config, manifest, target_names, checks))

    resolved_state_path: Path | None = None
    if live:
        resolved_state_path = (
            state_path.resolve() if state_path else config.health.state_path(config.root)
        )
        state = load_state(resolved_state_path)
        results.extend(
            _live_target_results(
                config,
                inputs,
                target_names,
                env=environment,
                session=session,
                state=state,
                checks=checks,
                now=current,
            )
        )
        state["updated_at"] = _now_iso(current)
        save_state(resolved_state_path, state)

    summary = {status: 0 for status in ("pass", "fail", "warn", "info")}
    for result in results:
        summary[result["status"]] = summary.get(result["status"], 0) + 1
    report = {
        "schema_version": 1,
        "generated_at": _now_iso(current),
        "live": live,
        "window": config.health.window,
        "targets": target_names or list(config.targets),
        "state_path": str(resolved_state_path) if resolved_state_path else None,
        "summary": summary,
        "catalog": {
            **_catalog_summary(inputs.catalog),
            "checks": [
                {
                    "id": check["id"],
                    "title": check["title"],
                    "group": check["group"],
                    "area": check["area"],
                    "implementation": check["implementation"],
                    "targets": check.get("targets", []),
                    "covered_by": check.get("covered_by"),
                }
                for check in inputs.catalog
            ],
        },
        "checks": results,
    }
    return report


def _md(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def build_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Detection health report",
        "",
        f"- Mode: {'live' if report['live'] else 'offline'}",
        f"- Generated: {report['generated_at']}",
        f"- Window: {report['window']}",
        f"- Targets: {', '.join(report['targets'])}",
    ]
    if report.get("state_path"):
        lines.append(f"- State: {report['state_path']}")
    lines.extend(
        [
            "",
            f"**{sum(summary.values())} checks - {summary.get('pass', 0)} pass, "
            f"{summary.get('fail', 0)} fail, {summary.get('warn', 0)} warn, "
            f"{summary.get('info', 0)} info**",
            "",
            "## Failures",
            "",
        ]
    )
    failures = [check for check in report["checks"] if check["status"] == "fail"]
    if not failures:
        lines.append("No failures.")
    else:
        lines.extend(
            [
                "| Check | Target | Source | Message |",
                "|---|---|---|---|",
            ]
        )
        for check in failures:
            lines.append(
                f"| {_md(check['id'])} | {_md(check.get('target') or '-')} | "
                f"{_md(check.get('source') or '-')} | {_md(check['message'])} |"
            )
    warnings = [check for check in report["checks"] if check["status"] in {"warn", "info"}]
    if warnings:
        lines.extend(
            [
                "",
                "## Warnings and notes",
                "",
                "| Status | Check | Target | Source | Message |",
                "|---|---|---|---|---|",
            ]
        )
        for check in warnings:
            lines.append(
                f"| {check['status']} | {_md(check['id'])} | {_md(check.get('target') or '-')} | "
                f"{_md(check.get('source') or '-')} | {_md(check['message'])} |"
            )
    lines.extend(
        [
            "",
            "## All checks",
            "",
            "| Status | Check | Group | Target | Source | Message |",
            "|---|---|---|---|---|---|",
        ]
    )
    for check in report["checks"]:
        lines.append(
            f"| {check['status']} | {_md(check['id'])} | {_md(check['group'])} | "
            f"{_md(check.get('target') or '-')} | {_md(check.get('source') or '-')} | "
            f"{_md(check['message'])} |"
        )
    catalog_summary = report["catalog"]
    lines.extend(
        [
            "",
            "## Health catalog",
            "",
            f"{catalog_summary['total']} checks catalogued from the health slide and related work: "
            + ", ".join(
                f"{count} {name}"
                for name, count in sorted(catalog_summary["by_implementation"].items())
            )
            + ". Implementation status and target coverage are listed in `health/catalog.yml` and "
            "`docs/health.md`.",
            "",
        ]
    )
    return "\n".join(lines)


def write_health_report(report: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "health.json"
    markdown_path = out_dir / "health.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    markdown_path.write_text(build_markdown(report), encoding="utf-8")
    return {"json": json_path, "markdown": markdown_path}

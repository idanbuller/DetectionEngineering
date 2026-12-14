"""Load health source contracts and the check catalog."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

FIELD_TYPES = {"string", "number", "boolean", "object", "array", "null"}
IMPLEMENTATIONS = {"implemented", "covered", "cataloged"}


class HealthSpecError(ValueError):
    """Raised when health/sources.yml or health/catalog.yml is malformed."""


@dataclass(frozen=True)
class TargetFields:
    index: str | None
    filter: str | None
    timestamp: str
    required: dict[str, str]
    host: str | None
    eventcode: str | None
    expected_eventcodes: tuple[str, ...]


@dataclass(frozen=True)
class SourceSpec:
    name: str
    description: str
    rules: tuple[str, ...]
    fixture_contract: dict[str, str]
    splunk: TargetFields | None
    elastic: TargetFields | None

    def matches_rule(self, rule_rel_path: str) -> bool:
        return any(fnmatch.fnmatchcase(rule_rel_path, pattern) for pattern in self.rules)

    def target_fields(self, backend: str) -> TargetFields | None:
        if backend == "splunk":
            return self.splunk
        if backend in {"eql", "lucene", "esql", "elasticsearch"}:
            return self.elastic
        return None


def _mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise HealthSpecError(f"{where} must be a mapping")
    return value


def _unknown(data: dict[str, Any], allowed: set[str], where: str) -> None:
    extra = sorted(set(data) - allowed)
    if extra:
        raise HealthSpecError(f"{where} has unknown key(s): {', '.join(extra)}")


def _string(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HealthSpecError(f"{where} must be a non-empty string")
    return value.strip()


def _field_types(value: Any, where: str) -> dict[str, str]:
    data = _mapping(value, where)
    result: dict[str, str] = {}
    for field, type_name in data.items():
        if not isinstance(field, str) or not field:
            raise HealthSpecError(f"{where}: field names must be non-empty strings")
        if type_name not in FIELD_TYPES:
            raise HealthSpecError(
                f"{where}.{field}: type must be one of {', '.join(sorted(FIELD_TYPES))}"
            )
        result[field] = type_name
    if not result:
        raise HealthSpecError(f"{where} must contain at least one field")
    return result


def _parse_fields(raw: Any, where: str) -> dict[str, Any]:
    data = _mapping(raw, where)
    _unknown(
        data,
        {"required", "host", "eventcode", "expected_eventcodes"},
        where,
    )
    required = _field_types(data.get("required", {}), f"{where}.required")
    host = data.get("host")
    if host is not None:
        host = _string(host, f"{where}.host")
    eventcode = data.get("eventcode")
    if eventcode is not None:
        eventcode = _string(eventcode, f"{where}.eventcode")
    expected_raw = data.get("expected_eventcodes", [])
    if not isinstance(expected_raw, list) or not all(
        isinstance(item, str) and item for item in expected_raw
    ):
        raise HealthSpecError(f"{where}.expected_eventcodes must be a list of strings")
    if expected_raw and not eventcode:
        raise HealthSpecError(f"{where}.expected_eventcodes requires fields.eventcode")
    return {
        "required": required,
        "host": host,
        "eventcode": eventcode,
        "expected_eventcodes": tuple(expected_raw),
    }


def _parse_splunk(raw: Any, where: str) -> TargetFields:
    data = _mapping(raw, where)
    _unknown(data, {"filter", "timestamp", "fields"}, where)
    splunk_filter = _string(data.get("filter"), f"{where}.filter")
    timestamp = _string(data.get("timestamp", "_time"), f"{where}.timestamp")
    fields = _parse_fields(data.get("fields", {}), f"{where}.fields")
    return TargetFields(
        index=None,
        filter=splunk_filter,
        timestamp=timestamp,
        required=fields["required"],
        host=fields["host"],
        eventcode=fields["eventcode"],
        expected_eventcodes=fields["expected_eventcodes"],
    )


def _parse_elastic(raw: Any, where: str) -> TargetFields:
    data = _mapping(raw, where)
    _unknown(data, {"index", "timestamp", "fields"}, where)
    index = _string(data.get("index"), f"{where}.index")
    timestamp = _string(data.get("timestamp", "@timestamp"), f"{where}.timestamp")
    fields = _parse_fields(data.get("fields", {}), f"{where}.fields")
    return TargetFields(
        index=index,
        filter=None,
        timestamp=timestamp,
        required=fields["required"],
        host=fields["host"],
        eventcode=fields["eventcode"],
        expected_eventcodes=fields["expected_eventcodes"],
    )


def load_sources(path: Path) -> dict[str, SourceSpec]:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise HealthSpecError(f"could not read {path}: {exc}") from exc
    data = _mapping(raw, str(path))
    _unknown(data, {"version", "sources"}, str(path))
    if data.get("version", 1) != 1:
        raise HealthSpecError(f"{path}: unsupported version")
    raw_sources = _mapping(data.get("sources"), f"{path}.sources")
    if not raw_sources:
        raise HealthSpecError(f"{path}.sources must not be empty")

    sources: dict[str, SourceSpec] = {}
    for name, raw_source in raw_sources.items():
        where = f"sources.{name}"
        source = _mapping(raw_source, where)
        _unknown(
            source,
            {"description", "rules", "fixture_contract", "splunk", "elastic"},
            where,
        )
        rules = source.get("rules")
        if (
            not isinstance(rules, list)
            or not rules
            or not all(isinstance(item, str) and item for item in rules)
        ):
            raise HealthSpecError(f"{where}.rules must be a non-empty list of rule paths/globs")
        fixture_contract = _field_types(
            source.get("fixture_contract", {}), f"{where}.fixture_contract"
        )
        splunk = _parse_splunk(source["splunk"], f"{where}.splunk") if "splunk" in source else None
        elastic = (
            _parse_elastic(source["elastic"], f"{where}.elastic") if "elastic" in source else None
        )
        if splunk is None and elastic is None:
            raise HealthSpecError(f"{where} must define at least one of splunk or elastic")
        description = source.get("description", "")
        if not isinstance(description, str):
            raise HealthSpecError(f"{where}.description must be a string")
        sources[name] = SourceSpec(
            name=name,
            description=description.strip(),
            rules=tuple(rules),
            fixture_contract=fixture_contract,
            splunk=splunk,
            elastic=elastic,
        )
    return sources


def load_catalog(path: Path) -> list[dict[str, Any]]:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise HealthSpecError(f"could not read {path}: {exc}") from exc
    data = _mapping(raw, str(path))
    _unknown(data, {"version", "checks"}, str(path))
    checks = data.get("checks")
    if not isinstance(checks, list) or not checks:
        raise HealthSpecError(f"{path}.checks must be a non-empty list")
    seen: set[str] = set()
    result: list[dict[str, Any]] = []
    for index, item in enumerate(checks):
        where = f"checks[{index}]"
        check = _mapping(item, where)
        _unknown(
            check,
            {
                "id",
                "title",
                "group",
                "area",
                "question",
                "implementation",
                "targets",
                "severity",
                "note",
                "covered_by",
            },
            where,
        )
        check_id = _string(check.get("id"), f"{where}.id")
        if check_id in seen:
            raise HealthSpecError(f"{where}: duplicate check id '{check_id}'")
        seen.add(check_id)
        for key in ("title", "group", "area", "question"):
            _string(check.get(key), f"{where}.{key}")
        implementation = check.get("implementation")
        if implementation not in IMPLEMENTATIONS:
            raise HealthSpecError(
                f"{where}.implementation must be one of {', '.join(sorted(IMPLEMENTATIONS))}"
            )
        if implementation == "covered" and not isinstance(check.get("covered_by"), str):
            raise HealthSpecError(f"{where}.covered_by is required for covered checks")
        if implementation == "cataloged" and check.get("targets"):
            raise HealthSpecError(f"{where}: cataloged checks must not claim target support")
        targets = check.get("targets", [])
        if not isinstance(targets, list) or not all(isinstance(item, str) for item in targets):
            raise HealthSpecError(f"{where}.targets must be a list of strings")
        result.append(check)
    return result

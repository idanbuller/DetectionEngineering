from __future__ import annotations

from pathlib import Path

import pytest

from detops.healthspec import HealthSpecError, load_catalog, load_sources

REPO_ROOT = Path(__file__).resolve().parents[2]

SLIDE_CHECK_IDS = {
    # Detection: data died
    "log_coverage",
    "sourcetype_exists",
    "ingestion_latency",
    "cribl_field_drop",
    "parser_field_dead",
    # Detection: logic died
    "fields",
    "field_cardinality",
    "field_value_mismatch",
    "field_value_drift",
    "eventtype_tags",
    "event_filter_excludes",
    "filter_regex_dead",
    "macro_lookup",
    "macro_definition",
    "lookup_match_rate",
    "datamodel_acceleration",
    # Detection: the search is sick
    "bad_requests",
    "runtime_performance",
    "scheduler_skips",
    "schedule_window",
    "disabled",
    # Detection: the alert is sick
    "dead_silence",
    "rule_action",
    "notable_trend",
    "unrendered_tokens",
    "suppression",
    "throttle_effectiveness",
    "throttle_sanity",
    # Platform
    "meta_health",
    "index_health",
    "volume_trend",
    "source_stopped",
    "host_coverage",
    "host_drift",
    "host_missing_event",
    "eventcode_coverage",
    "eventtype_freshness",
    "sourcetype_latency",
    "event_time_extracted",
    "future_timestamps",
    "scheduler_starvation",
    # Schema
    "today_sample",
    "silent",
    "new_drift",
    "open_drift",
    "resolved_drift",
}


def test_catalog_covers_the_slide() -> None:
    catalog = load_catalog(REPO_ROOT / "health" / "catalog.yml")
    ids = {check["id"] for check in catalog}
    assert SLIDE_CHECK_IDS <= ids
    assert "schema_contract" in ids
    assert len(catalog) == 47
    implementations = {check["implementation"] for check in catalog}
    assert implementations == {"implemented", "covered", "cataloged"}
    by_id = {check["id"]: check for check in catalog}
    assert by_id["log_coverage"]["implementation"] == "implemented"
    assert by_id["runtime_performance"]["implementation"] == "cataloged"
    assert by_id["sourcetype_exists"]["covered_by"] == "log_coverage"


def test_sources_cover_all_curated_rules() -> None:
    sources = load_sources(REPO_ROOT / "health" / "sources.yml")
    rules = list((REPO_ROOT / "rules").rglob("*.yml"))
    rule_paths = {path.relative_to(REPO_ROOT / "rules").as_posix() for path in rules}
    mapped: dict[str, list[str]] = {}
    for name, source in sources.items():
        for rule in rule_paths:
            if source.matches_rule(rule):
                mapped.setdefault(rule, []).append(name)
    assert set(mapped) == rule_paths
    assert all(len(names) == 1 for names in mapped.values()), mapped
    assert sources["windows_process_creation"].splunk is not None
    assert sources["windows_process_creation"].splunk.required["process"] == "string"
    assert sources["windows_process_creation"].elastic is not None
    assert sources["windows_process_creation"].elastic.required["process.executable"] == "string"
    assert sources["aws_cloudtrail"].elastic is None


def test_catalog_rejects_cataloged_check_with_target_support(repo) -> None:
    path = repo.root / "catalog-invalid.yml"
    path.write_text(
        "version: 1\n"
        "checks:\n"
        "  - id: x\n"
        "    title: X\n"
        "    group: Test\n"
        "    area: Test\n"
        "    question: '?'\n"
        "    implementation: cataloged\n"
        "    targets: [splunk]\n",
        encoding="utf-8",
    )
    with pytest.raises(HealthSpecError, match="cataloged checks must not claim"):
        load_catalog(path)


def test_source_file_validation_errors(repo) -> None:
    path = repo.root / "sources-invalid.yml"
    path.write_text(
        "version: 1\n"
        "sources:\n"
        "  broken:\n"
        "    rules: [x.yml]\n"
        "    fixture_contract: {Image: string}\n"
        "    splunk:\n"
        "      filter: index=x\n"
        "      fields:\n"
        "        required: {}\n",
        encoding="utf-8",
    )
    with pytest.raises(HealthSpecError, match="at least one field"):
        load_sources(path)

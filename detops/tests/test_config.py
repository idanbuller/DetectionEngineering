from __future__ import annotations

import pytest

from detops.config import ConfigError, load_config


def test_loads_config_and_paths(repo) -> None:
    config = repo.load()
    assert config.root == repo.root.resolve()
    assert config.rules_dir == (repo.root / "rules").resolve()
    assert config.tests_dir == (repo.root / "tests").resolve()
    assert config.build_dir == (repo.root / "build").resolve()
    assert config.targets["splunk"].backend == "splunk"
    assert config.targets["splunk"].artifact == "splunk_savedsearches"
    assert config.targets["splunk"].enabled is True


def test_finds_config_walking_up(repo) -> None:
    nested = repo.root / "rules" / "windows"
    config = load_config(start=nested)
    assert config.config_path == (repo.root / "detops.yml").resolve()


def test_rejects_unknown_target_key(repo) -> None:
    repo.write_config(
        targets={
            "splunk": {
                "backend": "splunk",
                "pipelines": [],
                "artifact": "splunk_savedsearches",
                "oops": 1,
            }
        }
    )
    with pytest.raises(ConfigError, match="unknown key"):
        repo.load()


def test_rejects_artifact_backend_mismatch(repo) -> None:
    repo.write_config(
        targets={
            "elastic": {
                "backend": "splunk",
                "pipelines": [],
                "artifact": "elastic_siem_ndjson",
            }
        }
    )
    with pytest.raises(ConfigError, match="requires backend 'eql'"):
        repo.load()


def test_accepts_wazuh_and_sentinel_artifacts(repo) -> None:
    repo.write_config(
        targets={
            "wazuh": {"backend": "wazuh", "pipelines": [], "artifact": "wazuh_rules_xml"},
            "sentinel": {
                "backend": "kusto",
                "pipelines": [],
                "artifact": "sentinel_analytics_rules",
                "interval": "5m",
                "lookback": "6m",
            },
        }
    )
    config = repo.load()
    assert config.targets["wazuh"].artifact == "wazuh_rules_xml"
    assert config.targets["sentinel"].artifact == "sentinel_analytics_rules"
    assert config.targets["sentinel"].interval == "5m"
    assert config.targets["sentinel"].lookback == "6m"


def test_elastic_target_requires_index_patterns(repo) -> None:
    repo.write_config(
        targets={
            "elastic": {
                "backend": "eql",
                "pipelines": [],
                "artifact": "elastic_siem_ndjson",
            }
        }
    )
    with pytest.raises(ConfigError, match="index_patterns"):
        repo.load()


def test_parses_excludes_and_matching(repo) -> None:
    repo.write_config(
        targets={
            "elastic": {
                "backend": "eql",
                "pipelines": [],
                "artifact": "elastic_siem_ndjson",
                "index_patterns": ["logs-*"],
                "exclude": [
                    "cloud/aws/*",
                    {"rule": "windows/process_creation/test_rule.yml", "reason": "not mapped"},
                ],
            }
        }
    )
    target = repo.load().targets["elastic"]
    assert target.exclusion_for("cloud/aws/rule.yml").rule == "cloud/aws/*"
    assert target.exclusion_for("windows/process_creation/test_rule.yml").reason == "not mapped"
    assert target.exclusion_for("linux/rule.yml") is None


def test_health_config_defaults_and_overrides(repo) -> None:
    config = repo.load()
    assert config.health.window == "24h"
    assert config.health.schema_drift_runs == 3
    assert (
        config.health.state_path(config.root) == (repo.root / "build/health/state.json").resolve()
    )

    repo.write_config(
        extra={
            "health": {
                "window": "6h",
                "max_ingestion_latency": "15m",
                "required_field_threshold": 0.9,
                "schema_drift_runs": 2,
                "sample_size": 5,
                "state_file": "state/health.json",
            }
        }
    )
    config = repo.load()
    assert config.health.window == "6h"
    assert config.health.max_ingestion_latency == "15m"
    assert config.health.required_field_threshold == 0.9
    assert config.health.schema_drift_runs == 2
    assert config.health.sample_size == 5
    assert config.health.state_path(repo.root) == (repo.root / "state/health.json").resolve()


@pytest.mark.parametrize(
    "health, message",
    [
        ({"required_field_threshold": 1.1}, "between 0 and 1"),
        ({"schema_drift_runs": 0}, "integer >= 1"),
        ({"sample_size": 101}, "<= 100"),
        ({"wat": 1}, "unknown key"),
    ],
)
def test_health_config_rejects_invalid_values(repo, health, message) -> None:
    repo.write_config(extra={"health": health})
    with pytest.raises(ConfigError, match=message):
        repo.load()


def test_pipeline_file_must_exist(repo) -> None:
    repo.write_config(
        targets={
            "splunk": {
                "backend": "splunk",
                "pipelines": ["pipelines/missing.yml"],
                "artifact": "splunk_savedsearches",
            }
        }
    )
    with pytest.raises(ConfigError, match="pipeline file not found"):
        repo.load()


def test_rejects_bad_version_and_missing_targets(repo) -> None:
    repo.write_config(extra={"version": 2})
    with pytest.raises(ConfigError, match="unsupported config version"):
        repo.load()
    repo.write_config(targets={})
    with pytest.raises(ConfigError, match="at least one target"):
        repo.load()


def test_explicit_missing_config(repo) -> None:
    with pytest.raises(ConfigError, match="config file not found"):
        load_config(config_path=repo.root / "nope.yml")

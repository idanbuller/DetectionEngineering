"""Configuration loading for detops."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

CONFIG_FILE = "detops.yml"

ALLOWED_ARTIFACTS = {
    "query_files",
    "splunk_savedsearches",
    "elastic_siem_ndjson",
    "wazuh_rules_xml",
    "sentinel_analytics_rules",
}

ARTIFACT_BACKENDS = {
    "query_files": None,
    "splunk_savedsearches": "splunk",
    "elastic_siem_ndjson": "eql",
    "wazuh_rules_xml": "wazuh",
    "sentinel_analytics_rules": "kusto",
}


class ConfigError(ValueError):
    """Raised when detops.yml is missing, malformed, or internally inconsistent."""


@dataclass(frozen=True)
class PolicyConfig:
    require_tests: bool = True
    require_negative_tests: bool = True
    require_mitre_technique: bool = True
    require_references: bool = True
    require_false_positives: bool = True
    min_description_length: int = 20
    max_title_length: int = 120
    allowed_statuses: tuple[str, ...] = (
        "stable",
        "test",
        "experimental",
        "deprecated",
        "unsupported",
    )
    allowed_levels: tuple[str, ...] = (
        "informational",
        "low",
        "medium",
        "high",
        "critical",
    )


@dataclass(frozen=True)
class ExcludeConfig:
    rule: str
    reason: str = ""

    def matches(self, rule_rel_path: str) -> bool:
        return fnmatch.fnmatchcase(rule_rel_path, self.rule)


@dataclass(frozen=True)
class TargetConfig:
    name: str
    backend: str
    pipelines: tuple[str, ...]
    format: str = "default"
    artifact: str = "query_files"
    sigma_bin_env: str | None = None
    exclude: tuple[ExcludeConfig, ...] = ()
    index_patterns: tuple[str, ...] = ()
    interval: str = "5m"
    lookback: str = "6m"
    max_signals: int = 100
    enabled: bool = False
    schedule: dict[str, str] = field(default_factory=dict)

    def exclusion_for(self, rule_rel_path: str) -> ExcludeConfig | None:
        for exclusion in self.exclude:
            if exclusion.matches(rule_rel_path):
                return exclusion
        return None


@dataclass(frozen=True)
class HealthConfig:
    sources_file: str = "health/sources.yml"
    window: str = "24h"
    min_events: int = 1
    max_ingestion_latency: str = "30m"
    required_field_threshold: float = 0.99
    max_future_events: int = 0
    min_hosts: int = 1
    volume_drop_percent: float = 50.0
    volume_spike_percent: float = 200.0
    schema_drift_runs: int = 3
    sample_size: int = 10
    state_file: str = "build/health/state.json"

    def sources_path(self, root: Path) -> Path:
        return (root / self.sources_file).resolve()

    def state_path(self, root: Path) -> Path:
        return (root / self.state_file).resolve()


@dataclass(frozen=True)
class Config:
    root: Path
    config_path: Path
    rules_dir: Path
    tests_dir: Path
    build_dir: Path
    policy: PolicyConfig
    targets: dict[str, TargetConfig]
    health: HealthConfig = field(default_factory=HealthConfig)

    @property
    def rules_dir_rel(self) -> str:
        return self.rules_dir.relative_to(self.root).as_posix()


def _expect_mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a mapping")
    return value


def _expect_list(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise ConfigError(f"{where} must be a list")
    return value


def _expect_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where} must be a non-empty string")
    return value


def _unknown_keys(mapping: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise ConfigError(f"{where} has unknown key(s): {', '.join(unknown)}")


def _parse_policy(raw: Any) -> PolicyConfig:
    if raw is None:
        return PolicyConfig()
    data = _expect_mapping(raw, "policy")
    allowed = {
        "require_tests",
        "require_negative_tests",
        "require_mitre_technique",
        "require_references",
        "require_false_positives",
        "min_description_length",
        "max_title_length",
        "allowed_statuses",
        "allowed_levels",
    }
    _unknown_keys(data, allowed, "policy")
    defaults = PolicyConfig()
    kwargs: dict[str, Any] = {}
    for key in (
        "require_tests",
        "require_negative_tests",
        "require_mitre_technique",
        "require_references",
        "require_false_positives",
    ):
        value = data.get(key, getattr(defaults, key))
        if not isinstance(value, bool):
            raise ConfigError(f"policy.{key} must be true or false")
        kwargs[key] = value
    for key, minimum in (("min_description_length", 1), ("max_title_length", 10)):
        value = data.get(key, getattr(defaults, key))
        if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
            raise ConfigError(f"policy.{key} must be an integer >= {minimum}")
        kwargs[key] = value
    for key in ("allowed_statuses", "allowed_levels"):
        value = data.get(key, getattr(defaults, key))
        values = _expect_list(value, f"policy.{key}")
        if not values or not all(isinstance(item, str) and item for item in values):
            raise ConfigError(f"policy.{key} must be a non-empty list of strings")
        kwargs[key] = tuple(values)
    return PolicyConfig(**kwargs)


def _parse_health(raw: Any) -> HealthConfig:
    if raw is None:
        return HealthConfig()
    data = _expect_mapping(raw, "health")
    allowed = {
        "sources_file",
        "window",
        "min_events",
        "max_ingestion_latency",
        "required_field_threshold",
        "max_future_events",
        "min_hosts",
        "volume_drop_percent",
        "volume_spike_percent",
        "schema_drift_runs",
        "sample_size",
        "state_file",
    }
    _unknown_keys(data, allowed, "health")
    defaults = HealthConfig()
    kwargs: dict[str, Any] = {}
    for key in ("sources_file", "window", "max_ingestion_latency", "state_file"):
        value = data.get(key, getattr(defaults, key))
        if not isinstance(value, str) or not value.strip():
            raise ConfigError(f"health.{key} must be a non-empty string")
        kwargs[key] = value.strip()
    for key, minimum in (("min_events", 0), ("max_future_events", 0), ("min_hosts", 0)):
        value = data.get(key, getattr(defaults, key))
        if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
            raise ConfigError(f"health.{key} must be an integer >= {minimum}")
        kwargs[key] = value
    for key, minimum in (("schema_drift_runs", 1), ("sample_size", 1)):
        value = data.get(key, getattr(defaults, key))
        if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
            raise ConfigError(f"health.{key} must be an integer >= {minimum}")
        kwargs[key] = value
    if kwargs["sample_size"] > 100:
        raise ConfigError("health.sample_size must be <= 100")
    threshold = data.get("required_field_threshold", defaults.required_field_threshold)
    if (
        not isinstance(threshold, (int, float))
        or isinstance(threshold, bool)
        or not 0 <= threshold <= 1
    ):
        raise ConfigError("health.required_field_threshold must be a number between 0 and 1")
    kwargs["required_field_threshold"] = float(threshold)
    for key, minimum in (("volume_drop_percent", 0.0), ("volume_spike_percent", 0.0)):
        value = data.get(key, getattr(defaults, key))
        if not isinstance(value, (int, float)) or isinstance(value, bool) or value < minimum:
            raise ConfigError(f"health.{key} must be a number >= {minimum}")
        kwargs[key] = float(value)
    return HealthConfig(**kwargs)


def _parse_excludes(raw: Any, where: str) -> tuple[ExcludeConfig, ...]:
    if raw is None:
        return ()
    items = _expect_list(raw, where)
    excludes: list[ExcludeConfig] = []
    for index, item in enumerate(items):
        if isinstance(item, str):
            if not item.strip():
                raise ConfigError(f"{where}[{index}] must not be empty")
            excludes.append(ExcludeConfig(rule=item.strip()))
            continue
        data = _expect_mapping(item, f"{where}[{index}]")
        _unknown_keys(data, {"rule", "reason"}, f"{where}[{index}]")
        rule = _expect_str(data.get("rule"), f"{where}[{index}].rule")
        reason = data.get("reason", "")
        if not isinstance(reason, str):
            raise ConfigError(f"{where}[{index}].reason must be a string")
        excludes.append(ExcludeConfig(rule=rule, reason=reason.strip()))
    return tuple(excludes)


def _parse_schedule(raw: Any, where: str) -> dict[str, str]:
    if raw is None:
        return {}
    data = _expect_mapping(raw, where)
    _unknown_keys(data, {"cron", "earliest", "latest"}, where)
    schedule: dict[str, str] = {}
    for key, value in data.items():
        schedule[key] = _expect_str(value, f"{where}.{key}")
    return schedule


def _parse_target(name: str, raw: Any, root: Path) -> TargetConfig:
    where = f"targets.{name}"
    data = _expect_mapping(raw, where)
    allowed = {
        "backend",
        "pipelines",
        "format",
        "artifact",
        "sigma_bin_env",
        "exclude",
        "index_patterns",
        "interval",
        "lookback",
        "max_signals",
        "enabled",
        "schedule",
    }
    _unknown_keys(data, allowed, where)

    backend = _expect_str(data.get("backend"), f"{where}.backend")
    pipeline_items = _expect_list(data.get("pipelines", []), f"{where}.pipelines")
    pipelines: list[str] = []
    for index, item in enumerate(pipeline_items):
        pipeline = _expect_str(item, f"{where}.pipelines[{index}]")
        if pipeline.endswith((".yml", ".yaml")) or "/" in pipeline or "\\" in pipeline:
            if not (root / pipeline).is_file():
                raise ConfigError(
                    f"{where}.pipelines[{index}]: pipeline file not found: {pipeline}"
                )
        pipelines.append(pipeline)

    output_format = data.get("format", "default")
    if not isinstance(output_format, str) or not output_format:
        raise ConfigError(f"{where}.format must be a non-empty string")

    artifact = data.get("artifact", "query_files")
    if artifact not in ALLOWED_ARTIFACTS:
        raise ConfigError(
            f"{where}.artifact must be one of: {', '.join(sorted(ALLOWED_ARTIFACTS))}"
        )
    required_backend = ARTIFACT_BACKENDS[artifact]
    if required_backend is not None and backend != required_backend:
        raise ConfigError(
            f"{where}.artifact '{artifact}' requires backend '{required_backend}', got '{backend}'"
        )

    sigma_bin_env = data.get("sigma_bin_env")
    if sigma_bin_env is not None:
        sigma_bin_env = _expect_str(sigma_bin_env, f"{where}.sigma_bin_env")

    index_patterns_raw = data.get("index_patterns", [])
    index_patterns = _expect_list(index_patterns_raw, f"{where}.index_patterns")
    if not all(isinstance(item, str) and item for item in index_patterns):
        raise ConfigError(f"{where}.index_patterns must contain non-empty strings")
    if artifact == "elastic_siem_ndjson" and not index_patterns:
        raise ConfigError(
            f"{where}.index_patterns must list at least one index pattern for Elastic rules"
        )

    interval = data.get("interval", "5m")
    lookback = data.get("lookback", "6m")
    if not isinstance(interval, str) or not interval:
        raise ConfigError(f"{where}.interval must be a non-empty string")
    if not isinstance(lookback, str) or not lookback:
        raise ConfigError(f"{where}.lookback must be a non-empty string")

    max_signals = data.get("max_signals", 100)
    if not isinstance(max_signals, int) or isinstance(max_signals, bool) or max_signals < 1:
        raise ConfigError(f"{where}.max_signals must be an integer >= 1")

    enabled = data.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError(f"{where}.enabled must be true or false")

    return TargetConfig(
        name=name,
        backend=backend,
        pipelines=tuple(pipelines),
        format=output_format,
        artifact=artifact,
        sigma_bin_env=sigma_bin_env,
        exclude=_parse_excludes(data.get("exclude"), f"{where}.exclude"),
        index_patterns=tuple(index_patterns),
        interval=interval,
        lookback=lookback,
        max_signals=max_signals,
        enabled=enabled,
        schedule=_parse_schedule(data.get("schedule"), f"{where}.schedule"),
    )


def find_config_path(start: Path | str | None = None, explicit: Path | str | None = None) -> Path:
    """Return the detops.yml path, walking up from *start* unless explicitly given."""

    if explicit is not None:
        path = Path(explicit).expanduser().resolve()
        if not path.is_file():
            raise ConfigError(f"config file not found: {path}")
        return path
    current = Path(start or Path.cwd()).expanduser().resolve()
    if current.is_file():
        current = current.parent
    for candidate_dir in (current, *current.parents):
        candidate = candidate_dir / CONFIG_FILE
        if candidate.is_file():
            return candidate
    raise ConfigError(
        f"could not find {CONFIG_FILE} in {current} or any parent directory; "
        "run from the repository root or pass --config"
    )


def load_config(config_path: Path | str | None = None, start: Path | str | None = None) -> Config:
    path = find_config_path(start=start, explicit=config_path)
    root = path.parent
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"could not read {path}: {exc}") from exc
    if raw is None:
        raise ConfigError(f"{path} is empty")
    data = _expect_mapping(raw, str(path))
    _unknown_keys(
        data,
        {"version", "rules_dir", "tests_dir", "build_dir", "policy", "targets", "health"},
        str(path),
    )
    version = data.get("version", 1)
    if version != 1:
        raise ConfigError(f"unsupported config version: {version!r} (expected 1)")
    rules_dir = (root / _expect_str(data.get("rules_dir", "rules"), "rules_dir")).resolve()
    tests_dir = (root / _expect_str(data.get("tests_dir", "tests"), "tests_dir")).resolve()
    build_dir = (root / _expect_str(data.get("build_dir", "build"), "build_dir")).resolve()

    targets_raw = _expect_mapping(data.get("targets"), "targets")
    if not targets_raw:
        raise ConfigError("targets must define at least one target")
    targets = {
        name: _parse_target(name, raw_target, root) for name, raw_target in targets_raw.items()
    }
    return Config(
        root=root,
        config_path=path,
        rules_dir=rules_dir,
        tests_dir=tests_dir,
        build_dir=build_dir,
        policy=_parse_policy(data.get("policy")),
        targets=targets,
        health=_parse_health(data.get("health")),
    )

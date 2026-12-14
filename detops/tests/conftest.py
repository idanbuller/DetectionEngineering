from __future__ import annotations

import copy
import shutil
import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml

from detops.config import Config, load_config

RULE_ID = "11111111-1111-4111-8111-111111111111"
RULE_REL = "windows/process_creation/test_rule.yml"
TEST_REL = "windows/process_creation/test_rule.test.yml"

BASE_RULE: dict[str, Any] = {
    "title": "Test Encoded PowerShell",
    "id": RULE_ID,
    "status": "test",
    "description": "Detects a synthetic encoded PowerShell command used by unit tests.",
    "references": ["https://example.invalid/test-rule"],
    "author": "detops tests",
    "date": "2026-01-01",
    "tags": ["attack.execution", "attack.t1059.001"],
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {
        "selection": {
            "Image|endswith": "\\powershell.exe",
            "CommandLine|contains": " -enc ",
        },
        "condition": "selection",
    },
    "falsepositives": ["None"],
    "level": "high",
}

BASE_CASES: list[dict[str, Any]] = [
    {
        "name": "encoded command",
        "expect": "match",
        "events": [
            {
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": "powershell.exe -enc SQBFAFgA",
            }
        ],
    },
    {
        "name": "normal command",
        "expect": "no_match",
        "events": [
            {
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": "powershell.exe -File daily.ps1",
            }
        ],
    },
]


class Repo:
    """A tiny throwaway detection repo used by unit tests."""

    def __init__(self, root: Path):
        self.root = root

    def write_rule(self, data: dict[str, Any] | None = None, rel: str = RULE_REL) -> Path:
        path = self.root / "rules" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            yaml.safe_dump(data if data is not None else copy.deepcopy(BASE_RULE), sort_keys=False),
            encoding="utf-8",
        )
        return path

    def remove_rule(self, rel: str = RULE_REL) -> None:
        path = self.root / "rules" / rel
        if path.exists():
            path.unlink()

    def write_test(
        self,
        cases: list[dict[str, Any]] | None = None,
        *,
        rule_rel: str = RULE_REL,
        rel: str = TEST_REL,
    ) -> Path:
        path = self.root / "tests" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        doc = {
            "rule": rule_rel,
            "description": "Unit-test fixture",
            "cases": cases if cases is not None else copy.deepcopy(BASE_CASES),
        }
        path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        return path

    def remove_test(self, rel: str = TEST_REL) -> None:
        path = self.root / "tests" / rel
        if path.exists():
            path.unlink()

    def write_health(
        self,
        sources: dict[str, Any] | None = None,
        catalog: list[dict[str, Any]] | None = None,
    ) -> None:
        health_dir = self.root / "health"
        health_dir.mkdir(parents=True, exist_ok=True)
        source_doc = {
            "version": 1,
            "sources": sources
            if sources is not None
            else {
                "test_process": {
                    "description": "Test process source",
                    "rules": [RULE_REL],
                    "fixture_contract": {"Image": "string", "CommandLine": "string"},
                    "splunk": {
                        "filter": "index=test",
                        "fields": {
                            "required": {"process": "string"},
                            "host": "host",
                            "eventcode": "EventCode",
                            "expected_eventcodes": ["1"],
                        },
                    },
                    "elastic": {
                        "index": "logs-test-*",
                        "timestamp": "@timestamp",
                        "fields": {
                            "required": {"process.executable": "string"},
                            "host": "host.name",
                            "eventcode": "event.code",
                            "expected_eventcodes": ["1"],
                        },
                    },
                }
            },
        }
        (health_dir / "sources.yml").write_text(
            yaml.safe_dump(source_doc, sort_keys=False), encoding="utf-8"
        )
        if catalog is None:
            check_ids = [
                "meta_health",
                "bad_requests",
                "unrendered_tokens",
                "disabled",
                "schema_contract",
                "log_coverage",
                "ingestion_latency",
                "parser_field_dead",
                "future_timestamps",
                "host_coverage",
                "eventcode_coverage",
                "volume_trend",
                "today_sample",
                "silent",
                "new_drift",
                "open_drift",
                "resolved_drift",
            ]
            catalog = [
                {
                    "id": check_id,
                    "title": check_id,
                    "group": "Test",
                    "area": "Test",
                    "question": "Test?",
                    "implementation": "implemented",
                    "targets": ["offline"],
                    "severity": "medium",
                }
                for check_id in check_ids
            ]
        catalog_doc = {"version": 1, "checks": catalog}
        (health_dir / "catalog.yml").write_text(
            yaml.safe_dump(catalog_doc, sort_keys=False), encoding="utf-8"
        )

    def write_config(
        self,
        *,
        targets: dict[str, Any] | None = None,
        policy: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Path:
        doc: dict[str, Any] = {
            "version": 1,
            "rules_dir": "rules",
            "tests_dir": "tests",
            "build_dir": "build",
            "targets": targets
            if targets is not None
            else {
                "splunk": {
                    "backend": "splunk",
                    "pipelines": [],
                    "artifact": "splunk_savedsearches",
                    "enabled": True,
                }
            },
        }
        if policy is not None:
            doc["policy"] = policy
        if extra:
            doc.update(extra)
        path = self.root / "detops.yml"
        path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        return path

    def load(self) -> Config:
        return load_config(self.root / "detops.yml")


@pytest.fixture
def repo() -> Repo:
    # Use a plain directory instead of pytest's tmp_path. pytest creates private (0700)
    # temp directories, which some confined Windows runner tokens cannot list. These
    # directories inherit normal workspace permissions and are cleaned up below.
    test_root = Path(__file__).resolve().parents[1] / ".testwork"
    root = test_root / f"repo-{uuid.uuid4().hex[:12]}"
    root.mkdir(parents=True)
    instance = Repo(root)
    instance.write_rule()
    instance.write_test()
    instance.write_config()
    try:
        yield instance
    finally:
        shutil.rmtree(root, ignore_errors=True)

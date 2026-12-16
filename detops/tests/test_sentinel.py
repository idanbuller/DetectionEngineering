from __future__ import annotations

import json
import uuid

from detops.config import TargetConfig
from detops.sentinel import render_sentinel_arm_template


def _target(**overrides) -> TargetConfig:
    values = {
        "name": "sentinel",
        "backend": "kusto",
        "pipelines": (),
        "artifact": "sentinel_analytics_rules",
        "interval": "5m",
        "lookback": "6m",
        "enabled": False,
    }
    values.update(overrides)
    return TargetConfig(**values)


def _entry(**overrides) -> dict:
    entry = {
        "status": "compiled",
        "id": "11111111-1111-4111-8111-111111111111",
        "title": "Test Sentinel Rule",
        "description": "A synthetic rule for Sentinel renderer tests.",
        "level": "high",
        "path": "windows/process_creation/test.yml",
        "query": 'DeviceProcessEvents | where FolderPath endswith "\\\\x.exe"',
        "tags": ["attack.execution", "attack.t1059.001"],
    }
    entry.update(overrides)
    return entry


def test_sentinel_arm_template_contains_scheduled_rule() -> None:
    template = json.loads(render_sentinel_arm_template([_entry()], _target()))
    assert template["$schema"].startswith("https://schema.management.azure.com/")
    assert template["parameters"]["workspaceName"]["type"] == "string"
    assert len(template["resources"]) == 1
    resource = template["resources"][0]
    assert resource["type"] == "Microsoft.SecurityInsights/alertRules"
    assert resource["kind"] == "Scheduled"
    assert resource["name"] == _entry()["id"]
    assert "parameters('workspaceName')" in resource["scope"]
    properties = resource["properties"]
    assert properties["displayName"] == "detops - Test Sentinel Rule"
    assert properties["severity"] == "High"
    assert properties["enabled"] is False
    assert properties["queryFrequency"] == "PT5M"
    assert properties["queryPeriod"] == "PT6M"
    assert properties["triggerOperator"] == "GreaterThan"
    assert properties["triggerThreshold"] == 0
    assert properties["tactics"] == ["Execution"]
    assert properties["techniques"] == ["T1059.001"]


def test_sentinel_arm_template_uses_uuid_fallback_and_severity() -> None:
    entry = _entry(
        id="not-a-uuid",
        title="Critical synthetic",
        level="critical",
        tags=["attack.defense-impairment", "attack.t1685"],
    )
    template = json.loads(
        render_sentinel_arm_template([entry], _target(enabled=True, interval="1h", lookback="1d"))
    )
    resource = template["resources"][0]
    uuid.UUID(resource["name"])
    properties = resource["properties"]
    assert properties["severity"] == "High"
    assert properties["tactics"] == ["DefenseEvasion"]
    assert properties["techniques"] == ["T1685"]
    assert properties["enabled"] is True
    assert properties["queryFrequency"] == "PT1H"
    assert properties["queryPeriod"] == "P1D"


def test_sentinel_arm_template_skips_uncompiled_entries() -> None:
    template = json.loads(
        render_sentinel_arm_template([_entry(), _entry(status="error", query=None)], _target())
    )
    assert len(template["resources"]) == 1

"""Render Microsoft Sentinel scheduled analytics rules as an ARM template."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any, Sequence

from .config import TargetConfig

SENTINEL_SEVERITY = {
    "informational": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "High",
}

SENTINEL_TACTICS = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "ResourceDevelopment",
    "initial-access": "InitialAccess",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "PrivilegeEscalation",
    "defense-evasion": "DefenseEvasion",
    "defense-impairment": "DefenseEvasion",
    "credential-access": "CredentialAccess",
    "discovery": "Discovery",
    "lateral-movement": "LateralMovement",
    "collection": "Collection",
    "command-and-control": "CommandAndControl",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
    "pre-attack": "PreAttack",
    "impair-process-control": "ImpairProcessControl",
}


def _iso_duration(value: object, fallback: str) -> str:
    if isinstance(value, str):
        match = re.fullmatch(r"(\d+)([smhd])", value.strip())
        if match:
            number, unit = match.groups()
            if unit == "d":
                return f"P{number}D"
            return f"PT{number}" + {"s": "S", "m": "M", "h": "H"}.get(unit, "M")
    return fallback


def _rule_name(entry: dict[str, Any]) -> str:
    rule_id = entry.get("id")
    if isinstance(rule_id, str) and rule_id.strip():
        try:
            return str(uuid.UUID(rule_id.strip()))
        except ValueError:
            pass
    return str(uuid.uuid5(uuid.NAMESPACE_URL, str(entry.get("path", "detops-rule"))))


def _tactics_and_techniques(tags: Sequence[str]) -> tuple[list[str], list[str]]:
    tactics: list[str] = []
    techniques: list[str] = []
    for tag in tags:
        lower = str(tag).lower()
        if not lower.startswith("attack."):
            continue
        value = lower.split(".", 1)[1]
        if re.fullmatch(r"t\d{4}(?:\.\d{3})?", value):
            technique = value.upper()
            if technique not in techniques:
                techniques.append(technique)
        else:
            tactic = SENTINEL_TACTICS.get(value)
            if tactic and tactic not in tactics:
                tactics.append(tactic)
    return tactics, techniques


def render_sentinel_arm_template(entries: Sequence[dict[str, Any]], target: TargetConfig) -> str:
    """Return a deploymentTemplate JSON document for scheduled Sentinel analytics rules."""

    resources: list[dict[str, Any]] = []
    for entry in entries:
        if entry.get("status") != "compiled" or not entry.get("query"):
            continue
        tactics, techniques = _tactics_and_techniques(entry.get("tags", []))
        properties: dict[str, Any] = {
            "displayName": f"detops - {entry.get('title', '')}".strip(" -"),
            "description": entry.get("description", ""),
            "severity": SENTINEL_SEVERITY.get(str(entry.get("level", "")).lower(), "Medium"),
            "enabled": target.enabled,
            "query": entry["query"],
            "queryFrequency": _iso_duration(target.interval, "PT5M"),
            "queryPeriod": _iso_duration(target.lookback, "PT6M"),
            "triggerOperator": "GreaterThan",
            "triggerThreshold": 0,
            "suppressionDuration": "PT5H",
            "suppressionEnabled": False,
            "tactics": tactics,
            "techniques": techniques,
            "incidentConfiguration": {
                "createIncident": True,
                "groupingConfiguration": {
                    "enabled": False,
                    "reopenClosedIncident": False,
                    "lookbackDuration": "PT5H",
                    "matchingMethod": "AllEntities",
                    "groupByEntities": [],
                    "groupByAlertDetails": [],
                    "groupByCustomDetails": [],
                },
            },
            "eventGroupingSettings": {"aggregationKind": "SingleAlert"},
        }
        resources.append(
            {
                "type": "Microsoft.SecurityInsights/alertRules",
                "apiVersion": "2021-03-01-preview",
                "scope": (
                    "[resourceId('Microsoft.OperationalInsights/workspaces', "
                    "parameters('workspaceName'))]"
                ),
                "name": _rule_name(entry),
                "kind": "Scheduled",
                "properties": properties,
            }
        )
    template = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {
            "workspaceName": {
                "type": "string",
                "metadata": {
                    "description": "Log Analytics workspace with Microsoft Sentinel enabled"
                },
            }
        },
        "resources": resources,
    }
    return json.dumps(template, indent=2, ensure_ascii=False) + "\n"

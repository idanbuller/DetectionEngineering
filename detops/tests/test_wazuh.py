from __future__ import annotations

import copy
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from detops.compiler import compile_repository
from detops.rules import Rule
from detops.wazuh import WazuhCompileError, compile_wazuh_rule, render_wazuh_file


def _rule(detection: dict, **overrides) -> Rule:
    data = {
        "title": "Synthetic Wazuh test rule",
        "id": "22222222-2222-4222-8222-222222222222",
        "status": "test",
        "description": "Synthetic rule used by the Wazuh compiler unit tests.",
        "references": ["https://example.invalid/rule"],
        "author": "detops tests",
        "tags": ["attack.execution", "attack.t1059.001"],
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": detection,
        "level": "high",
    }
    data.update(overrides)
    return Rule(path=Path("rule.yml"), rel_path="windows/process_creation/test.yml", data=data)


def test_wazuh_compiles_fields_scope_and_metadata() -> None:
    rule = _rule(
        {
            "selection": {
                "Image|endswith": "\\powershell.exe",
                "CommandLine|contains": " -enc ",
            },
            "condition": "selection",
        }
    )
    result = compile_wazuh_rule(rule)
    root = ET.fromstring(result.xml)
    assert root.tag == "group"
    rules = root.findall("rule")
    assert len(rules) == 1
    assert rules[0].get("id") == "100100"
    assert result.rule_count == 1
    assert result.next_id == 100101
    fields = {field.get("name"): field for field in rules[0].findall("field")}
    assert rules[0].find("if_group") is None
    assert fields["win.system.providerName"].text.startswith("(?i)^Microsoft")
    assert fields["win.system.eventID"].text == "(?i)^1$"
    assert fields["win.eventdata.image"].text.endswith(r"powershell\.exe$)")
    # The trailing space in the Sigma value must survive in the compiled pattern.
    assert fields["win.eventdata.commandLine"].text.endswith(r" \-enc\ )")
    assert rules[0].findtext("mitre/id") == "T1059.001"


def test_wazuh_expands_selection_or_and_negated_filter() -> None:
    rule = _rule(
        {
            "selection": [
                {"Image|endswith": ["\\powershell.exe", "\\pwsh.exe"]},
                {"OriginalFileName": ["PowerShell.EXE", "pwsh.dll"]},
            ],
            "filter": {"CommandLine|contains": " -ExecutionPolicy "},
            "condition": "selection and not filter",
        }
    )
    result = compile_wazuh_rule(rule)
    root = ET.fromstring(result.xml)
    rules = root.findall("rule")
    assert len(rules) == 2
    assert [rule.get("id") for rule in rules] == ["100100", "100101"]
    for element in rules:
        negated = element.findall('field[@negate="yes"]')
        assert len(negated) == 1
        names = {field.get("name") for field in element.findall("field")}
        assert "win.eventdata.commandLine" in names
        assert "win.system.eventID" in names
    assert any(
        any(
            field.get("name") == "win.eventdata.originalFileName"
            for field in element.findall("field")
        )
        for element in rules
    )
    assert any(
        any(field.get("name") == "win.eventdata.image" for field in element.findall("field"))
        for element in rules
    )


def test_wazuh_aws_rule_keeps_amazon_parent_scope() -> None:
    rule = _rule(
        {
            "selection": {
                "eventName": "ConsoleLogin",
                "additionalEventData.MFAUsed": "NO",
                "responseElements.ConsoleLogin": "Success",
            },
            "condition": "selection",
        },
        logsource={"product": "aws", "service": "cloudtrail"},
        title="Synthetic AWS Wazuh rule",
    )
    result = compile_wazuh_rule(rule)
    root = ET.fromstring(result.xml)
    element = root.find("rule")
    assert element.findtext("if_group") == "amazon"
    names = {field.get("name") for field in element.findall("field")}
    assert "aws.eventName" in names
    assert "aws.additionalEventData.MFAUsed" in names
    assert "integration" in names
    assert "aws.source" in names


def test_wazuh_all_of_and_contains_all_are_conjunctions() -> None:
    rule = _rule(
        {
            "selection_img": {"Image|endswith": "\\rundll32.exe"},
            "selection_cli": {"CommandLine|contains|all": ["comsvcs", "full"]},
            "condition": "all of selection_*",
        }
    )
    result = compile_wazuh_rule(rule)
    root = ET.fromstring(result.xml)
    rules = root.findall("rule")
    assert len(rules) == 1
    command_fields = [
        field
        for field in rules[0].findall("field")
        if field.get("name") == "win.eventdata.commandLine"
    ]
    assert len(command_fields) == 2
    assert all(field.get("negate") is None for field in command_fields)


def test_wazuh_refuses_unmapped_logsource_and_fields() -> None:
    linux = _rule(
        {"selection": {"CommandLine|contains": "/tmp/"}, "condition": "selection"},
        logsource={"product": "linux", "category": "process_creation"},
    )
    with pytest.raises(WazuhCompileError, match="no faithful Wazuh 4.x field mapping"):
        compile_wazuh_rule(linux)

    unknown = _rule(
        {"selection": {"NoSuchField": "x"}, "condition": "selection"},
    )
    with pytest.raises(WazuhCompileError, match="no reviewed Wazuh mapping"):
        compile_wazuh_rule(unknown)


def test_wazuh_artifact_is_one_xml_group(repo) -> None:
    target = {
        "wazuh": {
            "backend": "wazuh",
            "pipelines": [],
            "artifact": "wazuh_rules_xml",
        }
    }
    repo.write_config(targets=target)
    result = compile_repository(repo.load())
    manifest = result.manifest["targets"]["wazuh"]
    assert manifest["counts"]["compiled"] == 1
    assert manifest["artifacts"] == ["compile/wazuh/detops_rules.xml"]
    artifact = repo.root / "build" / manifest["artifacts"][0]
    root = ET.fromstring(artifact.read_text(encoding="utf-8"))
    assert root.tag == "group"
    assert root.get("name") == "detops,"
    assert len(root.findall("rule")) == 1
    assert root.find("rule").get("id") == "100100"


def test_wazuh_file_combines_rule_fragments() -> None:
    first = compile_wazuh_rule(
        _rule({"selection": {"Image|endswith": "\\powershell.exe"}, "condition": "selection"}),
        next_id=100100,
    )
    second = compile_wazuh_rule(
        _rule(
            {"selection": {"Image|endswith": "\\pwsh.exe"}, "condition": "selection"},
            title="Synthetic second rule",
        ),
        next_id=first.next_id,
    )
    entries = [
        {"status": "compiled", "query": first.xml},
        {"status": "compiled", "query": second.xml},
    ]
    text = render_wazuh_file(entries)
    root = ET.fromstring(text)
    assert len(root.findall("rule")) == 2
    assert [rule.get("id") for rule in root.findall("rule")] == ["100100", "100101"]
    assert "Generated by detops" in text


def test_wazuh_rule_data_is_not_mutated() -> None:
    data = {
        "title": "Mutable?",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"selection": {"Image|endswith": "\\x.exe"}, "condition": "selection"},
    }
    original = copy.deepcopy(data)
    compile_wazuh_rule(
        Rule(path=Path("rule.yml"), rel_path="windows/process_creation/x.yml", data=data)
    )
    assert data == original

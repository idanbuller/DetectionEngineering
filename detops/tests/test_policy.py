from __future__ import annotations

import copy

from conftest import BASE_CASES, BASE_RULE, RULE_ID
from detops.policy import validate_repository


def _codes(result) -> set[str]:
    return {issue.code for issue in result.issues}


def test_clean_repo_passes(repo) -> None:
    result = validate_repository(repo.load())
    assert result.ok
    assert result.errors == []
    assert result.rule_count == 1
    assert result.test_file_count == 1
    assert result.test_case_count == 2
    assert result.rules_with_tests == 1


def test_missing_negative_case_fails(repo) -> None:
    repo.write_test(cases=[BASE_CASES[0]])
    result = validate_repository(repo.load())
    assert not result.ok
    assert "missing_negative_test" in _codes(result)


def test_missing_tests_fails(repo) -> None:
    repo.remove_test()
    result = validate_repository(repo.load())
    assert not result.ok
    assert "missing_tests" in _codes(result)


def test_tests_for_unknown_rule_fail(repo) -> None:
    repo.remove_test()
    repo.write_test(rule_rel="windows/process_creation/missing.yml")
    result = validate_repository(repo.load())
    assert "unknown_rule" in _codes(result)
    assert "missing_tests" in _codes(result)


def test_metadata_errors(repo) -> None:
    data = copy.deepcopy(BASE_RULE)
    data["id"] = "not-a-uuid"
    data["level"] = "severe"
    data["description"] = "short"
    data["tags"] = ["attack.execution"]
    repo.write_rule(data)
    result = validate_repository(repo.load())
    codes = _codes(result)
    assert {
        "invalid_id",
        "invalid_level",
        "description_too_short",
        "missing_attack_technique",
    } <= codes


def test_required_fields_missing(repo) -> None:
    data = copy.deepcopy(BASE_RULE)
    for field in ("title", "references", "falsepositives", "logsource"):
        data.pop(field)
    repo.write_rule(data)
    result = validate_repository(repo.load())
    assert "missing_field" in _codes(result)


def test_condition_errors_and_unused_selection_warning(repo) -> None:
    data = copy.deepcopy(BASE_RULE)
    data["detection"] = {
        "selection": {"Image|endswith": "\\powershell.exe"},
        "unused_filter": {"User": "admin"},
        "condition": "all of missing_*",
    }
    repo.write_rule(data)
    result = validate_repository(repo.load())
    assert "invalid_condition" in _codes(result)
    assert any(
        issue.code == "unused_selection" and "unused_filter" in issue.message
        for issue in result.issues
    )


def test_malformed_test_file_is_reported(repo) -> None:
    path = repo.write_test()
    path.write_text("rule: windows/process_creation/test_rule.yml\ncases: nope\n", encoding="utf-8")
    result = validate_repository(repo.load())
    assert "test_spec" in _codes(result)


def test_duplicate_ids_and_titles(repo) -> None:
    duplicate = copy.deepcopy(BASE_RULE)
    duplicate["id"] = RULE_ID.upper()
    repo.write_rule(duplicate, rel="windows/process_creation/duplicate.yml")
    repo.write_test(rule_rel="windows/process_creation/duplicate.yml", rel="duplicate.test.yml")
    result = validate_repository(repo.load())
    assert "duplicate_id" in _codes(result)
    assert "duplicate_title" in _codes(result)


def test_test_must_have_positive_case(repo) -> None:
    repo.write_test(cases=[BASE_CASES[1]])
    result = validate_repository(repo.load())
    assert "missing_positive_test" in _codes(result)

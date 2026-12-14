"""Policy validation for Sigma rules and their fixture tests."""

from __future__ import annotations

import datetime as dt
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config, PolicyConfig
from .rules import Rule, load_rules
from .testcases import TestFile, load_tests

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
TECHNIQUE_TAG_RE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$", re.IGNORECASE)
DATE_FORMATS = ("%Y-%m-%d", "%Y/%m/%d")
REQUIRED_FIELDS = (
    "id",
    "title",
    "status",
    "description",
    "author",
    "date",
    "tags",
    "logsource",
    "detection",
    "level",
)


@dataclass(frozen=True)
class Issue:
    severity: str
    code: str
    message: str
    file: str
    rule_id: str | None = None
    case: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "file": self.file,
            "rule_id": self.rule_id,
            "case": self.case,
        }


@dataclass
class ValidationResult:
    issues: list[Issue] = field(default_factory=list)
    rule_count: int = 0
    test_file_count: int = 0
    test_case_count: int = 0
    rules_with_tests: int = 0

    @property
    def errors(self) -> list[Issue]:
        return [issue for issue in self.issues if issue.severity == "error"]

    @property
    def warnings(self) -> list[Issue]:
        return [issue for issue in self.issues if issue.severity == "warning"]

    @property
    def ok(self) -> bool:
        return not self.errors

    def add(self, severity: str, code: str, message: str, file: str, **kwargs: Any) -> None:
        self.issues.append(
            Issue(severity=severity, code=code, message=message, file=file, **kwargs)
        )


def _relative_to_root(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _check_date(value: Any) -> bool:
    if isinstance(value, dt.datetime):
        return True
    if isinstance(value, dt.date):
        return True
    if not isinstance(value, str):
        return False
    for date_format in DATE_FORMATS:
        try:
            dt.datetime.strptime(value, date_format)
            return True
        except ValueError:
            continue
    return False


def _string_list(value: Any) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(item, str) and item.strip() for item in value)
    )


def _wildcard_matches(pattern: str, name: str) -> bool:
    regex = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
    return re.fullmatch(regex, name) is not None


def _condition_checks(detection: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    """Return (errors, warnings, unused selection names) for a detection block."""

    errors: list[str] = []
    warnings: list[str] = []
    condition = detection.get("condition")
    selection_names = [key for key in detection if key != "condition"]
    if not isinstance(condition, str) or not condition.strip():
        return ["detection.condition must be a non-empty string"], warnings, []
    if not selection_names:
        return ["detection must define at least one selection"], warnings, []

    patterns = re.findall(r"\bof\s+([A-Za-z_][A-Za-z0-9_*]*)", condition)
    uses_them = False
    for pattern in patterns:
        if pattern == "them":
            uses_them = True
            continue
        matching = [name for name in selection_names if _wildcard_matches(pattern, name)]
        if not matching:
            errors.append(f"condition references '{pattern}' but no detection selection matches it")

    unused: list[str] = []
    for name in selection_names:
        direct_use = (
            re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", condition) is not None
        )
        pattern_use = any(_wildcard_matches(pattern, name) for pattern in patterns)
        if not (uses_them or direct_use or pattern_use):
            unused.append(name)
            warnings.append(f"detection selection '{name}' is not referenced by the condition")
    return errors, warnings, unused


def validate_rule(rule: Rule, policy: PolicyConfig) -> tuple[list[Issue], list[Issue]]:
    """Validate one rule. Returns (errors, warnings)."""

    errors: list[Issue] = []
    warnings: list[Issue] = []
    data = rule.data
    file_rel = rule.rel_path

    def error(code: str, message: str) -> None:
        errors.append(Issue("error", code, message, file_rel, rule_id=rule.id))

    def warning(code: str, message: str) -> None:
        warnings.append(Issue("warning", code, message, file_rel, rule_id=rule.id))

    if "correlation" in data and "detection" not in data:
        error(
            "unsupported_rule_type",
            "correlation rules are not supported by detkit 0.1; "
            "add a detection rule or extend detkit",
        )
        return errors, warnings

    required = list(REQUIRED_FIELDS)
    if policy.require_references:
        required.append("references")
    if policy.require_false_positives:
        required.append("falsepositives")
    for required_field in required:
        if required_field not in data or data[required_field] in (None, "", [], {}):
            error("missing_field", f"required field '{required_field}' is missing or empty")

    rule_id = data.get("id")
    if rule_id is not None:
        if not isinstance(rule_id, str) or not UUID_RE.match(rule_id):
            error("invalid_id", "id must be a UUID (8-4-4-4-12 hex characters)")
        else:
            try:
                uuid.UUID(rule_id)
            except ValueError:
                error("invalid_id", f"'{rule_id}' is not a valid UUID")

    title = data.get("title")
    if title is not None:
        if not isinstance(title, str) or not title.strip():
            error("invalid_title", "title must be a non-empty string")
        elif len(title) > policy.max_title_length:
            error(
                "title_too_long",
                f"title is {len(title)} characters; maximum is {policy.max_title_length}",
            )

    status = data.get("status")
    if status is not None:
        if not isinstance(status, str) or status not in policy.allowed_statuses:
            error(
                "invalid_status",
                f"status must be one of: {', '.join(policy.allowed_statuses)}",
            )

    level = data.get("level")
    if level is not None:
        if not isinstance(level, str) or level not in policy.allowed_levels:
            error(
                "invalid_level",
                f"level must be one of: {', '.join(policy.allowed_levels)}",
            )

    description = data.get("description")
    if description is not None:
        if (
            not isinstance(description, str)
            or len(description.strip()) < policy.min_description_length
        ):
            error(
                "description_too_short",
                f"description must contain at least {policy.min_description_length} characters",
            )

    author = data.get("author")
    if author is not None and (not isinstance(author, str) or not author.strip()):
        error("invalid_author", "author must be a non-empty string")

    date_value = data.get("date")
    if date_value is not None and not _check_date(date_value):
        error("invalid_date", "date must be YYYY-MM-DD or YYYY/MM/DD")
    modified_value = data.get("modified")
    if modified_value is not None:
        if not _check_date(modified_value):
            error("invalid_modified", "modified must be YYYY-MM-DD or YYYY/MM/DD")
        elif date_value is not None and _check_date(date_value):
            if str(modified_value) < str(date_value):
                warning("modified_before_date", "modified date is earlier than date")

    tags = data.get("tags")
    if tags is not None:
        if not _string_list(tags):
            error("invalid_tags", "tags must be a non-empty list of strings")
        else:
            if policy.require_mitre_technique and not any(
                TECHNIQUE_TAG_RE.match(tag) for tag in tags
            ):
                error(
                    "missing_attack_technique",
                    "tags must include at least one ATT&CK technique (attack.tXXXX[.YYY])",
                )

    references = data.get("references")
    if references is not None and not _string_list(references):
        error("invalid_references", "references must be a non-empty list of strings")

    falsepositives = data.get("falsepositives")
    if falsepositives is not None and not _string_list(falsepositives):
        error("invalid_falsepositives", "falsepositives must be a non-empty list of strings")

    logsource = data.get("logsource")
    if logsource is not None:
        if not isinstance(logsource, dict) or not any(
            isinstance(logsource.get(key), str) and logsource.get(key, "").strip()
            for key in ("category", "product", "service", "definition")
        ):
            error(
                "invalid_logsource",
                "logsource must define at least one of category, product, service or definition",
            )

    detection = data.get("detection")
    if detection is not None:
        if not isinstance(detection, dict):
            error("invalid_detection", "detection must be a mapping")
        else:
            condition_errors, condition_warnings, _ = _condition_checks(detection)
            for message in condition_errors:
                error("invalid_condition", message)
            for message in condition_warnings:
                warning("unused_selection", message)

    return errors, warnings


def validate_repository(config: Config) -> ValidationResult:
    result = ValidationResult()
    rules, rule_errors = load_rules(config.rules_dir)
    for rel_path, message in rule_errors:
        result.add(
            "error",
            "rule_yaml",
            message,
            f"{config.rules_dir_rel}/{rel_path}",
        )
    if not rules and not rule_errors:
        result.add(
            "error",
            "no_rules",
            f"no Sigma rules were found under {config.rules_dir_rel}/",
            config.rules_dir_rel,
        )

    tests, test_errors = load_tests(config.tests_dir)
    for rel_path, message in test_errors:
        result.add("error", "test_spec", message, f"tests/{rel_path}")

    result.rule_count = len(rules)
    result.test_file_count = len(tests)
    result.test_case_count = sum(len(test.cases) for test in tests)

    seen_ids: dict[str, str] = {}
    seen_titles: dict[str, str] = {}
    for rule in rules:
        rule_errors_list, rule_warnings = validate_rule(rule, config.policy)
        result.issues.extend(rule_errors_list)
        result.issues.extend(rule_warnings)
        if rule.id:
            normalized_id = rule.id.lower()
            if normalized_id in seen_ids:
                result.add(
                    "error",
                    "duplicate_id",
                    f"duplicate rule id; already used by {seen_ids[normalized_id]}",
                    rule.rel_path,
                    rule_id=rule.id,
                )
            else:
                seen_ids[normalized_id] = rule.rel_path
        if rule.title:
            normalized_title = rule.title.strip().lower()
            if normalized_title in seen_titles:
                result.add(
                    "error",
                    "duplicate_title",
                    f"duplicate rule title; already used by {seen_titles[normalized_title]}",
                    rule.rel_path,
                    rule_id=rule.id,
                )
            else:
                seen_titles[normalized_title] = rule.rel_path

    tests_by_rule: dict[str, list[TestFile]] = {}
    known_rules = {rule.rel_path: rule for rule in rules}
    for test in tests:
        tests_by_rule.setdefault(test.rule_rel_path, []).append(test)
        if test.rule_rel_path not in known_rules:
            result.add(
                "error",
                "unknown_rule",
                f"test references a rule that does not exist under {config.rules_dir_rel}/: "
                f"{test.rule_rel_path}",
                f"tests/{test.rel_path}",
            )

    for rule in rules:
        rule_tests = tests_by_rule.get(rule.rel_path, [])
        if rule_tests:
            result.rules_with_tests += 1
        if config.policy.require_tests and not rule_tests:
            result.add(
                "error",
                "missing_tests",
                "no fixture test file references this rule",
                rule.rel_path,
                rule_id=rule.id,
            )
            continue
        if not rule_tests:
            continue
        cases = [case for test in rule_tests for case in test.cases]
        if not any(case.expect == "match" for case in cases):
            result.add(
                "error",
                "missing_positive_test",
                "at least one 'expect: match' case is required",
                f"tests/{rule_tests[0].rel_path}",
                rule_id=rule.id,
            )
        if config.policy.require_negative_tests and not any(
            case.expect == "no_match" for case in cases
        ):
            result.add(
                "error",
                "missing_negative_test",
                "at least one 'expect: no_match' case is required",
                f"tests/{rule_tests[0].rel_path}",
                rule_id=rule.id,
            )
    return result

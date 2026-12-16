"""Compile Sigma rules to Wazuh 4.x XML rules.

There is no official pySigma Wazuh backend. This module implements the subset of Sigma
used by the curated detections and deliberately refuses terms it cannot render faithfully.
In particular, Wazuh rules are flat conjunctions, so field-level ORs are expanded into
disjunctive normal form and one sibling Wazuh rule is emitted per branch. Negated
conditions become ``<field negate="yes">`` conditions.
"""

from __future__ import annotations

import fnmatch
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, replace
from typing import Any, Iterable, Sequence

from .rules import Rule

WAZUH_LEVEL = {
    "informational": 3,
    "low": 7,
    "medium": 10,
    "high": 12,
    "critical": 15,
}

WINDOWS_PROCESS_FIELDS = {
    "Image": "win.eventdata.image",
    "ParentImage": "win.eventdata.parentImage",
    "CommandLine": "win.eventdata.commandLine",
    "ParentCommandLine": "win.eventdata.parentCommandLine",
    "OriginalFileName": "win.eventdata.originalFileName",
    "User": "win.eventdata.user",
    "CurrentDirectory": "win.eventdata.currentDirectory",
    "Hashes": "win.eventdata.hashes",
}

WINDOWS_REGISTRY_FIELDS = {
    "TargetObject": "win.eventdata.targetObject",
    "Details": "win.eventdata.details",
    "EventType": "win.eventdata.eventType",
    "User": "win.eventdata.user",
}

AWS_FIELDS = {
    "eventName": "aws.eventName",
    "eventSource": "aws.eventSource",
    "awsRegion": "aws.awsRegion",
    "sourceIPAddress": "aws.sourceIPAddress",
    "additionalEventData.MFAUsed": "aws.additionalEventData.MFAUsed",
    "responseElements.ConsoleLogin": "aws.responseElements.ConsoleLogin",
    "userIdentity.type": "aws.userIdentity.type",
    "userIdentity.accountId": "aws.userIdentity.accountId",
    "userIdentity.userName": "aws.userIdentity.userName",
}


class WazuhCompileError(ValueError):
    """Raised when a rule cannot be rendered faithfully as Wazuh 4.x XML."""


@dataclass(frozen=True)
class FieldMatch:
    field: str
    modifier: str
    values: tuple[str, ...]
    cased: bool = False
    negated: bool = False


@dataclass(frozen=True)
class AndNode:
    items: tuple[Any, ...]


@dataclass(frozen=True)
class OrNode:
    items: tuple[Any, ...]


@dataclass(frozen=True)
class NotNode:
    item: Any


@dataclass(frozen=True)
class RefNode:
    name: str


@dataclass(frozen=True)
class WazuhRuleResult:
    xml: str
    rule_count: int
    next_id: int


def _field_scope(
    rule: Rule,
) -> tuple[str | None, str, dict[str, str], list[tuple[str, str]]]:
    """Return (if_group, group_name, field_map, scope_fields)."""

    logsource = rule.data.get("logsource") or {}
    product = str(logsource.get("product", "")).strip().lower()
    category = str(logsource.get("category", "")).strip().lower()
    service = str(logsource.get("service", "")).strip().lower()
    if product == "windows" and category == "process_creation":
        return (
            None,
            "windows",
            WINDOWS_PROCESS_FIELDS,
            [
                ("win.system.providerName", "Microsoft-Windows-Sysmon"),
                ("win.system.eventID", "1"),
            ],
        )
    if product == "windows" and category == "registry_set":
        return (
            None,
            "windows",
            WINDOWS_REGISTRY_FIELDS,
            [
                ("win.system.providerName", "Microsoft-Windows-Sysmon"),
                ("win.system.eventID", "13"),
            ],
        )
    if product == "aws" and service == "cloudtrail":
        return (
            "amazon",
            "amazon,aws",
            AWS_FIELDS,
            [("integration", "aws"), ("aws.source", "cloudtrail")],
        )
    raise WazuhCompileError(
        "no faithful Wazuh 4.x field mapping for logsource "
        f"product={product or '-'} category={category or '-'} service={service or '-'}; "
        "Linux auditd has no single CommandLine field and macOS osquery process_events "
        "has no parent executable path"
    )


def _split_key(key: str) -> tuple[str, tuple[str, ...]]:
    parts = key.split("|")
    return parts[0], tuple(part.strip().lower() for part in parts[1:] if part.strip())


def _build_field_match(
    key: str,
    value: Any,
    field_map: dict[str, str],
    *,
    product: str,
) -> Any:
    field, modifiers = _split_key(key)
    if not field:
        raise WazuhCompileError(f"unfielded Sigma keyword {key!r} is not supported")
    allowed = {"contains", "startswith", "endswith", "all", "cased"}
    unknown = sorted(set(modifiers) - allowed)
    if unknown:
        raise WazuhCompileError(f"unsupported Wazuh Sigma modifier(s) {unknown} on field {field!r}")
    type_modifiers = [m for m in modifiers if m in {"contains", "startswith", "endswith"}]
    if len(type_modifiers) > 1:
        raise WazuhCompileError(f"multiple match modifiers on field {field!r}")
    modifier = type_modifiers[0] if type_modifiers else "exact"
    cased = "cased" in modifiers
    all_values = "all" in modifiers
    mapped_field = field_map.get(field)
    if mapped_field is None:
        raise WazuhCompileError(
            f"field {field!r} has no reviewed Wazuh mapping for product {product!r}"
        )
    values = value if isinstance(value, list) else [value]
    if not values:
        raise WazuhCompileError(f"empty value list for field {field!r}")
    rendered_values = tuple(str(item) for item in values)
    if all_values:
        return AndNode(
            tuple(
                FieldMatch(
                    field=mapped_field,
                    modifier=modifier,
                    values=(rendered,),
                    cased=cased,
                )
                for rendered in rendered_values
            )
        )
    return FieldMatch(
        field=mapped_field,
        modifier=modifier,
        values=rendered_values,
        cased=cased,
    )


def _selection_expression(
    selection: Any,
    field_map: dict[str, str],
    *,
    product: str,
) -> Any:
    if isinstance(selection, dict):
        items = []
        for key, value in selection.items():
            if key == "condition":
                raise WazuhCompileError("'condition' inside a selection is not supported")
            items.append(_build_field_match(key, value, field_map, product=product))
        return _and(items)
    if isinstance(selection, list):
        if not selection or not all(isinstance(item, dict) for item in selection):
            raise WazuhCompileError(
                "only lists of mappings are supported as selection alternatives"
            )
        return _or([_selection_expression(item, field_map, product=product) for item in selection])
    raise WazuhCompileError(f"unsupported selection value type: {type(selection).__name__}")


def _and(items: Iterable[Any]) -> Any:
    flat: list[Any] = []
    for item in items:
        if isinstance(item, AndNode):
            flat.extend(item.items)
        else:
            flat.append(item)
    if not flat:
        raise WazuhCompileError("empty AND expression")
    return flat[0] if len(flat) == 1 else AndNode(tuple(flat))


def _or(items: Iterable[Any]) -> Any:
    flat: list[Any] = []
    for item in items:
        if isinstance(item, OrNode):
            flat.extend(item.items)
        else:
            flat.append(item)
    if not flat:
        raise WazuhCompileError("empty OR expression")
    return flat[0] if len(flat) == 1 else OrNode(tuple(flat))


class _ConditionParser:
    def __init__(self, condition: str, selection_names: Sequence[str]) -> None:
        self.tokens = re.findall(r"[()]|[^\s()]+", condition)
        self.index = 0
        self.selections = list(selection_names)

    def parse(self) -> Any:
        if not self.tokens:
            raise WazuhCompileError("empty Sigma condition")
        node = self._parse_or()
        if self.index != len(self.tokens):
            raise WazuhCompileError(
                f"unexpected token {self.tokens[self.index]!r} in Sigma condition"
            )
        return node

    def _peek(self) -> str | None:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def _accept(self, word: str) -> bool:
        token = self._peek()
        if token is not None and token.lower() == word:
            self.index += 1
            return True
        return False

    def _parse_or(self) -> Any:
        items = [self._parse_and()]
        while self._accept("or"):
            items.append(self._parse_and())
        return _or(items)

    def _parse_and(self) -> Any:
        items = [self._parse_not()]
        while self._accept("and"):
            items.append(self._parse_not())
        return _and(items)

    def _parse_not(self) -> Any:
        if self._accept("not"):
            return NotNode(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> Any:
        token = self._peek()
        if token is None:
            raise WazuhCompileError("unexpected end of Sigma condition")
        if token == "(":
            self.index += 1
            node = self._parse_or()
            if not self._accept(")"):
                raise WazuhCompileError("unclosed parenthesis in Sigma condition")
            return node
        if token.lower() == "all" or token in {"1", "any"}:
            quantifier = token.lower()
            self.index += 1
            if not self._accept("of"):
                raise WazuhCompileError(f"expected 'of' after {quantifier!r} in condition")
            pattern = self._peek()
            if pattern is None:
                raise WazuhCompileError("expected a selection pattern after 'of'")
            self.index += 1
            if pattern.lower() == "them":
                names = list(self.selections)
            else:
                names = [name for name in self.selections if fnmatch.fnmatchcase(name, pattern)]
            if not names:
                raise WazuhCompileError(f"condition pattern {pattern!r} matched no selections")
            refs = [RefNode(name) for name in names]
            return _or(refs) if quantifier in {"1", "any"} else _and(refs)
        if token == ")":
            raise WazuhCompileError("unexpected ')' in Sigma condition")
        self.index += 1
        if token not in self.selections:
            raise WazuhCompileError(f"condition references unknown selection {token!r}")
        return RefNode(token)


def _expand_refs(node: Any, selections: dict[str, Any]) -> Any:
    if isinstance(node, RefNode):
        selection = selections.get(node.name)
        if selection is None:
            raise WazuhCompileError(f"condition references unknown selection {node.name!r}")
        return selection
    if isinstance(node, NotNode):
        return NotNode(_expand_refs(node.item, selections))
    if isinstance(node, AndNode):
        return AndNode(tuple(_expand_refs(item, selections) for item in node.items))
    if isinstance(node, OrNode):
        return OrNode(tuple(_expand_refs(item, selections) for item in node.items))
    return node


def _nnf(node: Any, negate: bool = False) -> Any:
    if isinstance(node, NotNode):
        return _nnf(node.item, not negate)
    if isinstance(node, FieldMatch):
        return replace(node, negated=node.negated ^ negate)
    if isinstance(node, AndNode):
        parts = tuple(_nnf(item, negate) for item in node.items)
        return OrNode(parts) if negate else AndNode(parts)
    if isinstance(node, OrNode):
        parts = tuple(_nnf(item, negate) for item in node.items)
        return AndNode(parts) if negate else OrNode(parts)
    if isinstance(node, RefNode):
        raise WazuhCompileError("unexpanded selection reference in condition")
    raise WazuhCompileError(f"unexpected AST node: {type(node).__name__}")


def _dnf(node: Any) -> list[frozenset[FieldMatch]]:
    if isinstance(node, FieldMatch):
        return [frozenset([node])]
    if isinstance(node, OrNode):
        branches: list[frozenset[FieldMatch]] = []
        for item in node.items:
            branches.extend(_dnf(item))
        return _dedupe_branches(branches)
    if isinstance(node, AndNode):
        branches = [frozenset()]
        for item in node.items:
            child_branches = _dnf(item)
            combined: list[frozenset[FieldMatch]] = []
            for left in branches:
                for right in child_branches:
                    merged = left | right
                    if not _contradiction(merged):
                        combined.append(merged)
            branches = _dedupe_branches(combined)
        return branches
    raise WazuhCompileError(f"unexpected AST node in DNF: {type(node).__name__}")


def _dedupe_branches(
    branches: Iterable[frozenset[FieldMatch]],
) -> list[frozenset[FieldMatch]]:
    seen: set[frozenset[FieldMatch]] = set()
    result: list[frozenset[FieldMatch]] = []
    for branch in branches:
        if branch in seen:
            continue
        seen.add(branch)
        result.append(branch)
    return result


def _contradiction(branch: frozenset[FieldMatch]) -> bool:
    for atom in branch:
        opposite = replace(atom, negated=not atom.negated)
        if opposite in branch:
            return True
    return False


def _pattern_for(atom: FieldMatch) -> str:
    if atom.modifier == "re":
        patterns = [value for value in atom.values]
    else:
        patterns = []
        for value in atom.values:
            if "*" in value or "?" in value:
                raise WazuhCompileError(
                    f"wildcard value {value!r} on field {atom.field!r} is not supported"
                )
            escaped = re.escape(value)
            if atom.modifier == "contains":
                escaped = escaped
            elif atom.modifier == "startswith":
                escaped = f"^{escaped}"
            elif atom.modifier == "endswith":
                escaped = f"{escaped}$"
            elif atom.modifier == "exact":
                escaped = f"^{escaped}$"
            else:
                raise WazuhCompileError(f"unknown Wazuh modifier {atom.modifier!r}")
            patterns.append(escaped)
    body = "(?:" + "|".join(patterns) + ")"
    return body if atom.cased else f"(?i){body}"


def _add_rule(
    root: ET.Element,
    *,
    rule_id: int,
    level: int,
    if_group: str | None,
    atoms: Sequence[FieldMatch],
    scope_fields: Sequence[tuple[str, str]],
    description: str,
    author: str,
    references: Sequence[str],
    techniques: Sequence[str],
) -> None:
    element = ET.SubElement(root, "rule", id=str(rule_id), level=str(level))
    if if_group:
        ET.SubElement(element, "if_group").text = if_group
    for field, value in scope_fields:
        ET.SubElement(element, "field", name=field, type="pcre2").text = f"(?i)^{re.escape(value)}$"
    for atom in atoms:
        attrs = {"name": atom.field, "type": "pcre2"}
        if atom.negated:
            attrs["negate"] = "yes"
        ET.SubElement(element, "field", **attrs).text = _pattern_for(atom)
    ET.SubElement(element, "description").text = description
    if author:
        ET.SubElement(element, "info", type="text").text = author
    for reference in references:
        if reference:
            ET.SubElement(element, "info", type="link").text = reference
    if techniques:
        mitre = ET.SubElement(element, "mitre")
        for technique in techniques:
            ET.SubElement(mitre, "id").text = technique
    ET.SubElement(element, "options").text = "no_full_log"


def compile_wazuh_rule(
    rule: Rule,
    *,
    next_id: int = 100100,
) -> WazuhRuleResult:
    """Compile one Sigma rule into a sequence of Wazuh 4.x XML ``<rule>`` elements."""

    data = rule.data
    detection = data.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise WazuhCompileError("Sigma rule has no detection.condition")
    if_group, group_name, field_map, scope_fields = _field_scope(rule)
    product = str((data.get("logsource") or {}).get("product", "")).strip().lower()
    selections = {
        name: _selection_expression(value, field_map, product=product)
        for name, value in detection.items()
        if name != "condition"
    }
    if not selections:
        raise WazuhCompileError("Sigma rule has no selections")
    condition = str(detection["condition"])
    condition = re.sub(r"\b(all|1)_of_", r"\1 of ", condition)
    parsed = _ConditionParser(condition, list(selections)).parse()
    expanded = _expand_refs(parsed, selections)
    branches = _dnf(_nnf(expanded))
    if not branches:
        raise WazuhCompileError("condition has no satisfiable branches")
    level = WAZUH_LEVEL.get(str(data.get("level", "informational")).lower())
    if level is None:
        raise WazuhCompileError(f"unknown Sigma level {data.get('level')!r}")
    title = str(data.get("title") or rule.rel_path)
    author = data.get("author") if isinstance(data.get("author"), str) else ""
    references = (
        [str(item) for item in data.get("references", []) if item]
        if isinstance(data.get("references"), list)
        else []
    )
    techniques = [
        str(tag).split(".", 1)[1].upper()
        for tag in data.get("tags", [])
        if isinstance(tag, str) and tag.lower().startswith("attack.t")
    ]

    wrapper = ET.Element("root")
    current = next_id
    for index, branch in enumerate(branches, start=1):
        if len(branches) == 1:
            description = title
        else:
            description = f"{title} (Wazuh variant {index}/{len(branches)})"
        _add_rule(
            wrapper,
            rule_id=current,
            level=level,
            if_group=if_group,
            atoms=sorted(branch, key=lambda atom: (atom.field, atom.modifier, atom.values)),
            scope_fields=scope_fields,
            description=description,
            author=author,
            references=references,
            techniques=techniques,
        )
        current += 1

    # Rename the temporary wrapper to a group so each rule file is valid on its own.
    group = ET.Element("group", name=f"detops,{group_name},")
    for child in list(wrapper):
        group.append(child)
    ET.indent(group, space="  ")
    xml = ET.tostring(group, encoding="unicode", short_empty_elements=False)
    return WazuhRuleResult(xml=xml, rule_count=len(branches), next_id=current)


def render_wazuh_file(entries: Sequence[dict[str, Any]]) -> str:
    """Combine per-rule XML fragments into one Wazuh local rules file."""

    fragments = [
        str(entry.get("query", "")).strip()
        for entry in entries
        if entry.get("status") == "compiled" and entry.get("query")
    ]
    # The fragments are group-wrapped; unwrap them so the combined file has a single root.
    root = ET.Element("root")
    for fragment in fragments:
        parsed = ET.fromstring(fragment)
        if parsed.tag == "group":
            for child in list(parsed):
                root.append(child)
        else:
            root.append(parsed)
    group = ET.Element("group", name="detops,")
    for child in list(root):
        group.append(child)
    ET.indent(group, space="  ")
    header = (
        "<!--\n"
        "  Generated by detops from Sigma rules. Do not edit by hand.\n"
        "  Install on a Wazuh 4.x manager as /var/ossec/etc/rules/detops_rules.xml,\n"
        "  then restart the manager. Rule IDs start at 100100 and can collide with\n"
        "  other local rules; review them before deployment.\n"
        "-->\n"
    )
    return header + ET.tostring(group, encoding="unicode", short_empty_elements=False) + "\n"

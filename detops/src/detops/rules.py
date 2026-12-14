"""Rule discovery and lightweight metadata helpers."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

ATTACK_TECHNIQUE_RE = re.compile(r"^t\d{4}(\.\d{3})?$")
ATTACK_TAG_RE = re.compile(r"^attack\.(.+)$")


class RuleLoadError(ValueError):
    """Raised when a rule file cannot be read as a YAML mapping."""


@dataclass(frozen=True)
class Rule:
    path: Path
    rel_path: str
    data: dict[str, Any]

    @property
    def id(self) -> str | None:
        value = self.data.get("id")
        return value if isinstance(value, str) else None

    @property
    def title(self) -> str:
        value = self.data.get("title")
        return value if isinstance(value, str) else ""

    @property
    def level(self) -> str:
        value = self.data.get("level")
        return value if isinstance(value, str) else ""

    @property
    def status(self) -> str:
        value = self.data.get("status")
        return value if isinstance(value, str) else ""

    @property
    def tags(self) -> list[str]:
        value = self.data.get("tags")
        if isinstance(value, list):
            return [item for item in value if isinstance(item, str)]
        return []

    @property
    def logsource(self) -> dict[str, Any]:
        value = self.data.get("logsource")
        return value if isinstance(value, dict) else {}

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    @property
    def safe_id(self) -> str:
        value = self.id or self.path.stem
        cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", value)
        return cleaned[:120] or "rule"

    def attack_tags(self) -> tuple[list[str], list[str]]:
        """Return (tactics, techniques) from `attack.<name>` tags."""

        tactics: list[str] = []
        techniques: list[str] = []
        for tag in self.tags:
            match = ATTACK_TAG_RE.match(tag.lower())
            if not match:
                continue
            name = match.group(1)
            if ATTACK_TECHNIQUE_RE.match(name):
                if name.upper() not in techniques:
                    techniques.append(name.upper())
            elif name not in tactics:
                tactics.append(name)
        return tactics, techniques


def load_rule_file(path: Path, rel_path: str) -> Rule:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RuleLoadError(f"could not parse YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise RuleLoadError("rule must be a YAML mapping")
    return Rule(path=path, rel_path=rel_path, data=raw)


def discover_rule_paths(rules_dir: Path) -> list[Path]:
    if not rules_dir.is_dir():
        return []
    paths = [
        path
        for path in rules_dir.rglob("*")
        if path.is_file()
        and path.suffix.lower() in {".yml", ".yaml"}
        and not path.name.startswith(".")
    ]
    return sorted(paths, key=lambda item: item.relative_to(rules_dir).as_posix())


def load_rules(rules_dir: Path) -> tuple[list[Rule], list[tuple[str, str]]]:
    """Load all rules. Returns (rules, errors as (file, message))."""

    rules: list[Rule] = []
    errors: list[tuple[str, str]] = []
    for path in discover_rule_paths(rules_dir):
        rel_path = path.relative_to(rules_dir).as_posix()
        try:
            rules.append(load_rule_file(path, rel_path))
        except RuleLoadError as exc:
            errors.append((rel_path, str(exc)))
    return rules, errors

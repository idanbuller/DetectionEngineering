"""Compare curated Sigma rules with an upstream SigmaHQ checkout by rule ID."""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass
from datetime import timezone
from pathlib import Path
from typing import Any

from .rules import Rule

DATE_FORMATS = ("%Y-%m-%d", "%Y/%m/%d")


@dataclass(frozen=True)
class DriftEntry:
    rule_id: str
    title: str
    local_path: str
    local_date: str | None
    upstream_path: str
    upstream_date: str | None
    upstream_title: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "title": self.title,
            "local_path": self.local_path,
            "local_date": self.local_date,
            "upstream_path": self.upstream_path,
            "upstream_date": self.upstream_date,
            "upstream_title": self.upstream_title,
        }


def _to_date(value: Any) -> dt.date | None:
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    if not isinstance(value, str):
        return None
    for date_format in DATE_FORMATS:
        try:
            return dt.datetime.strptime(value, date_format).date()
        except ValueError:
            continue
    return None


def _effective_date(rule: Rule) -> dt.date | None:
    for field in ("modified", "date"):
        parsed = _to_date(rule.data.get(field))
        if parsed is not None:
            return parsed
    return None


def _iso(value: dt.date | None) -> str | None:
    return value.isoformat() if value else None


def compare_rules(local_rules: list[Rule], upstream_rules: list[Rule]) -> dict[str, Any]:
    upstream_by_id: dict[str, Rule] = {}
    for rule in upstream_rules:
        if rule.id:
            upstream_by_id.setdefault(rule.id.lower(), rule)

    updates: list[DriftEntry] = []
    up_to_date: list[DriftEntry] = []
    local_newer: list[DriftEntry] = []
    unknown: list[DriftEntry] = []
    local_only: list[DriftEntry] = []

    for rule in local_rules:
        if not rule.id:
            continue
        upstream = upstream_by_id.get(rule.id.lower())
        local_date = _effective_date(rule)
        if upstream is None:
            local_only.append(
                DriftEntry(
                    rule_id=rule.id,
                    title=rule.title,
                    local_path=rule.rel_path,
                    local_date=_iso(local_date),
                    upstream_path="",
                    upstream_date=None,
                    upstream_title="",
                )
            )
            continue
        upstream_date = _effective_date(upstream)
        entry = DriftEntry(
            rule_id=rule.id,
            title=rule.title,
            local_path=rule.rel_path,
            local_date=_iso(local_date),
            upstream_path=upstream.rel_path,
            upstream_date=_iso(upstream_date),
            upstream_title=upstream.title,
        )
        if local_date is None or upstream_date is None:
            unknown.append(entry)
        elif upstream_date > local_date:
            updates.append(entry)
        elif local_date > upstream_date:
            local_newer.append(entry)
        else:
            up_to_date.append(entry)

    return {
        "schema_version": 1,
        "generated_at": dt.datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {
            "local_rules": len([rule for rule in local_rules if rule.id]),
            "upstream_rules": len(upstream_by_id),
            "up_to_date": len(up_to_date),
            "updates_available": len(updates),
            "local_newer": len(local_newer),
            "unknown_dates": len(unknown),
            "local_only": len(local_only),
        },
        "updates_available": [entry.to_dict() for entry in updates],
        "up_to_date": [entry.to_dict() for entry in up_to_date],
        "local_newer": [entry.to_dict() for entry in local_newer],
        "unknown_dates": [entry.to_dict() for entry in unknown],
        "local_only": [entry.to_dict() for entry in local_only],
    }


def _markdown_escape(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _upstream_link(path: str) -> str:
    if not path:
        return "n/a"
    return f"[{_markdown_escape(path)}](https://github.com/SigmaHQ/sigma/tree/master/{path})"


def _drift_table(entries: list[dict[str, Any]]) -> list[str]:
    lines = [
        "| Rule | ID | Local date | Upstream date | Upstream file |",
        "|---|---|---|---|---|",
    ]
    for entry in entries:
        lines.append(
            f"| {_markdown_escape(entry['title'])} | `{entry['id']}` | "
            f"{entry.get('local_date') or 'unknown'} | {entry.get('upstream_date') or 'unknown'} | "
            f"{_upstream_link(entry.get('upstream_path', ''))} |"
        )
    return lines


def build_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# SigmaHQ upstream drift",
        "",
        "> Informational report: curated rules are compared by Sigma `id` and the most recent of "
        "`modified` / `date`. A newer upstream date means a maintainer should review the change.",
        "",
        f"**{summary['local_rules']} local rules compared with {summary['upstream_rules']} "
        f"unique upstream IDs**",
        "",
        "| Result | Rules |",
        "|---|---:|",
        f"| Up to date | {summary['up_to_date']} |",
        f"| Updates available | {summary['updates_available']} |",
        f"| Local rule is newer | {summary['local_newer']} |",
        f"| Dates could not be compared | {summary['unknown_dates']} |",
        f"| Local only (custom or removed upstream) | {summary['local_only']} |",
        "",
    ]
    if report["updates_available"]:
        lines.extend(["## Updates available", ""])
        lines.extend(_drift_table(report["updates_available"]))
        lines.append("")
    else:
        lines.extend(["No upstream updates were detected by date.", ""])
    if report["unknown_dates"]:
        lines.extend(["## Dates could not be compared", ""])
        lines.extend(_drift_table(report["unknown_dates"]))
        lines.append("")
    if report["local_newer"]:
        lines.extend(["## Local rule is newer", ""])
        lines.extend(_drift_table(report["local_newer"]))
        lines.append("")
    if report["local_only"]:
        lines.extend(["## Local only", ""])
        lines.extend(
            [
                "These IDs are not present in the upstream checkout. They are either custom rules "
                "or rules removed/renamed upstream; review before deleting anything.",
                "",
                "| Rule | ID | Local path |",
                "|---|---|---|",
            ]
        )
        for entry in report["local_only"]:
            lines.append(
                f"| {_markdown_escape(entry['title'])} | `{entry['id']}` | "
                f"{_markdown_escape(entry['local_path'])} |"
            )
        lines.append("")
    return "\n".join(lines)


def write_report(report: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = out_dir / "upstream-drift.md"
    json_path = out_dir / "upstream-drift.json"
    markdown_path.write_text(build_markdown(report), encoding="utf-8")
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"markdown": markdown_path, "json": json_path}

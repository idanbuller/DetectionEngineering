"""Thin wrapper around the official Sigma CLI (conversion and event matching)."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .config import TargetConfig

DEFAULT_TIMEOUT_SECONDS = 300


class SigmaError(RuntimeError):
    """Raised when the Sigma CLI is unavailable or returns an error."""


@dataclass(frozen=True)
class MatchResult:
    matched: bool
    records: tuple[int, ...]
    stderr: str = ""


def resolve_sigma_binary(override: str | None = None, env: Mapping[str, str] | None = None) -> str:
    if override:
        return override
    environment = env if env is not None else os.environ
    return environment.get("DETOPS_SIGMA", "sigma")


def target_sigma_binary(target: TargetConfig, env: Mapping[str, str] | None = None) -> str:
    """Return the Sigma binary for a target, honoring its compatibility environment."""

    environment = env if env is not None else os.environ
    if target.sigma_bin_env:
        value = environment.get(target.sigma_bin_env)
        if not value:
            raise SigmaError(
                f"target '{target.name}' needs the Sigma CLI from a compatibility-pinned "
                f"environment; set {target.sigma_bin_env} to its executable (see docs/targets.md)"
            )
        return value
    return resolve_sigma_binary(env=environment)


def run_sigma(
    args: list[str],
    *,
    binary: str = "sigma",
    cwd: Path | None = None,
    input_text: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            [binary, *args],
            cwd=str(cwd) if cwd else None,
            input=input_text,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise SigmaError(
            f"Sigma CLI executable not found: {binary!r}. Install sigma-cli or pass a path."
        ) from exc
    except PermissionError as exc:
        raise SigmaError(f"Sigma CLI is not executable: {binary!r}") from exc
    except subprocess.TimeoutExpired as exc:
        raise SigmaError(f"Sigma CLI timed out after {timeout}s: {binary!r}") from exc


def _output_tail(stdout: str, stderr: str, limit: int = 1200) -> str:
    text = "\n".join(part.strip() for part in (stdout, stderr) if part and part.strip())
    if len(text) > limit:
        return "..." + text[-limit:]
    return text


def _logsource_args(logsource: Mapping[str, Any]) -> list[str]:
    args: list[str] = []
    for key in ("product", "category", "service"):
        value = logsource.get(key)
        if isinstance(value, str) and value.strip():
            args.extend([f"--{key}", value.strip()])
    return args


def match_events(
    rule_path: Path,
    events: list[dict[str, Any]],
    logsource: Mapping[str, Any],
    *,
    binary: str = "sigma",
    cwd: Path | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> MatchResult:
    """Run one rule against a list of events with pySigma's matching engine."""

    event_text = "".join(
        json.dumps(event, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
        for event in events
    )
    args = ["match", "-e", "-", "-f", "jsonl", "-F", "jsonl", "-q"]
    logsource_args = _logsource_args(logsource)
    if logsource_args:
        args.extend(logsource_args)
    else:
        args.append("--ignore-logsource")
    args.append(str(rule_path))

    completed = run_sigma(
        args,
        binary=binary,
        cwd=cwd,
        input_text=event_text,
        timeout=timeout,
    )
    if completed.returncode != 0:
        raise SigmaError(
            "sigma match failed for "
            f"{rule_path}: {_output_tail(completed.stdout, completed.stderr)}"
        )

    records: set[int] = set()
    for line in completed.stdout.splitlines():
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SigmaError(
                f"sigma match returned non-JSON output for {rule_path}: {line[:200]}"
            ) from exc
        for event in payload.get("events", []):
            record = event.get("record")
            if isinstance(record, int):
                records.add(record)
    return MatchResult(
        matched=bool(records), records=tuple(sorted(records)), stderr=completed.stderr
    )


def convert_rule(
    rule_path: Path,
    target: TargetConfig,
    *,
    binary: str,
    root: Path,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> str:
    """Compile one Sigma rule for one target and return the query text."""

    args = ["convert", "-t", target.backend]
    for pipeline in target.pipelines:
        args.extend(["-p", pipeline])
    args.extend(["-f", target.format, str(rule_path)])
    completed = run_sigma(args, binary=binary, cwd=root, timeout=timeout)
    query = completed.stdout.strip()
    if completed.returncode != 0 or not query:
        details = _output_tail(completed.stdout, completed.stderr)
        raise SigmaError(
            f"conversion failed for {rule_path.name} on target '{target.name}': {details}"
        )
    return query

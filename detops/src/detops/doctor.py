"""Environment diagnostics for configured Sigma targets."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from typing import Mapping

from .config import Config
from .rules import load_rule_file
from .sigma_cli import SigmaError, convert_rule, target_sigma_binary
from .wazuh import WazuhCompileError, compile_wazuh_rule

PROBE_RULE = """\
title: detops doctor probe
id: 6f0c0e4e-2d6e-4d0a-9f5a-0e0a5d7a0001
status: test
license: Detection Rule License (DRL) 1.1
description: Synthetic probe used by detops doctor to test a Sigma target pipeline.
references:
    - https://example.invalid/detops-doctor
author: detops
date: 2026-01-01
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\cmd.exe'
    condition: selection
falsepositives:
    - None
level: low
"""


@dataclass(frozen=True)
class DoctorResult:
    target: str
    ok: bool
    binary: str
    message: str


def check_targets(
    config: Config,
    target_names: list[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> list[DoctorResult]:
    environment = env if env is not None else os.environ
    names = target_names or list(config.targets)
    results: list[DoctorResult] = []
    probe_dir = config.build_dir / ".doctor"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_rule = probe_dir / "probe.yml"
    probe_rule.write_text(PROBE_RULE, encoding="utf-8")
    try:
        for name in names:
            target = config.targets.get(name)
            if target is None:
                results.append(DoctorResult(name, False, "", "unknown target"))
                continue
            try:
                if target.backend == "wazuh":
                    native = compile_wazuh_rule(load_rule_file(probe_rule, "probe.yml"))
                    results.append(
                        DoctorResult(
                            name,
                            bool(native.xml.strip()),
                            "detops (native Wazuh compiler)",
                            "native compiler produced Wazuh XML",
                        )
                    )
                    continue
                binary = target_sigma_binary(target, environment)
                query = convert_rule(probe_rule, target, binary=binary, root=config.root)
                ok = bool(query.strip())
                message = "pipeline produced a query" if ok else "pipeline produced an empty query"
                results.append(DoctorResult(name, ok, binary, message))
            except (SigmaError, WazuhCompileError) as exc:
                results.append(DoctorResult(name, False, "", str(exc)))
    finally:
        shutil.rmtree(probe_dir, ignore_errors=True)
    return results

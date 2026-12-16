"""Command line entry point for detops."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .compiler import CompileConfigError, compile_repository
from .config import Config, ConfigError, load_config
from .coverage import collect_coverage, target_summary_from_manifest, write_coverage
from .deploy import DeployError, deploy
from .doctor import check_targets
from .health import HealthError, run_health, write_health_report
from .health import build_markdown as build_health_markdown
from .policy import validate_repository
from .rules import load_rules
from .runner import RunnerError, run_tests, write_junit
from .sigma_cli import SigmaError, resolve_sigma_binary
from .upstream import build_markdown, compare_rules, write_report


def _print_issue(issue: Any) -> None:
    location = issue.file
    if issue.case:
        location += f" [{issue.case}]"
    print(f"{issue.severity.upper():7} {location}: [{issue.code}] {issue.message}")


def _load_config(args: argparse.Namespace) -> Config:
    return load_config(config_path=args.config)


def _cmd_validate(args: argparse.Namespace) -> int:
    config = _load_config(args)
    result = validate_repository(config)
    if args.json:
        print(
            json.dumps(
                {
                    "ok": result.ok,
                    "rule_count": result.rule_count,
                    "test_file_count": result.test_file_count,
                    "test_case_count": result.test_case_count,
                    "rules_with_tests": result.rules_with_tests,
                    "issues": [issue.to_dict() for issue in result.issues],
                },
                indent=2,
            )
        )
    else:
        for issue in result.issues:
            _print_issue(issue)
        print(
            f"Validated {result.rule_count} rule(s), {result.test_file_count} test file(s), "
            f"{result.test_case_count} case(s): {len(result.errors)} error(s), "
            f"{len(result.warnings)} warning(s)"
        )
    return 0 if result.ok else 1


def _rule_filter_from_args(args: argparse.Namespace) -> str | None:
    return getattr(args, "rule", None) or None


def _cmd_test(args: argparse.Namespace) -> int:
    config = _load_config(args)
    try:
        run = run_tests(
            config,
            sigma_binary=args.sigma or resolve_sigma_binary(),
            rule_filter=_rule_filter_from_args(args),
            test_filter=args.case,
        )
    except RunnerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.junit:
        write_junit(Path(args.junit), run)
    if args.verbose:
        for result in run.results:
            status = "PASS" if result.passed else "FAIL"
            matched = list(result.matched_records)
            print(
                f"{status}  {result.rule_path} :: {result.case_name} "
                f"(expect={result.expect}, matched={matched})"
            )
            if result.error:
                print(f"       error: {result.error}")
    else:
        for result in run.failures:
            print(f"FAIL  {result.rule_path} :: {result.case_name} (expect={result.expect})")
            if result.error:
                print(f"      error: {result.error}")
            else:
                print(f"      matched event records: {list(result.matched_records)}")
    print(
        f"Ran {run.total} case(s): {run.total - len(run.failures)} passed, "
        f"{len(run.failures)} failed"
    )
    if args.json:
        print(json.dumps([result.to_dict() for result in run.results], indent=2))
    return 0 if run.passed else 1


def _target_names(args: argparse.Namespace) -> list[str] | None:
    targets = getattr(args, "target", None)
    if not targets:
        return None
    names: list[str] = []
    for value in targets:
        names.extend(item.strip() for item in value.split(",") if item.strip())
    return names


def _compile_and_print(config: Config, target_names: list[str] | None) -> int:
    result = compile_repository(config, target_names=target_names)
    for name, target in result.manifest["targets"].items():
        counts = target.get("counts", {})
        print(
            f"{name}: {counts.get('compiled', 0)} compiled, "
            f"{counts.get('excluded', 0)} excluded, {counts.get('failed', 0)} failed"
        )
        if target.get("error"):
            print(f"  target error: {target['error']}", file=sys.stderr)
        for entry in target.get("rules", []):
            if entry.get("status") == "error":
                print(f"  ERROR {entry.get('path')}: {entry.get('error')}", file=sys.stderr)
    print(f"Manifest: {result.manifest_path}")
    return 0 if result.ok else 1


def _cmd_compile(args: argparse.Namespace) -> int:
    config = _load_config(args)
    try:
        return _compile_and_print(config, _target_names(args))
    except CompileConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _cmd_coverage(args: argparse.Namespace) -> int:
    config = _load_config(args)
    rules, errors = load_rules(config.rules_dir)
    if errors:
        for rel_path, message in errors:
            print(f"ERROR {rel_path}: {message}", file=sys.stderr)
        return 1
    manifest: dict[str, Any] | None = None
    manifest_path = config.build_dir / "compile" / "manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            manifest = None
    coverage = collect_coverage(rules)
    outputs = write_coverage(
        config,
        coverage,
        targets=target_summary_from_manifest(manifest),
        out_dir=Path(args.out_dir) if args.out_dir else None,
    )
    print(outputs["markdown"])
    print(f"Layer: {outputs['layer_path']}")
    print(f"Data:  {outputs['data_path']}")
    return 0


def _cmd_build(args: argparse.Namespace) -> int:
    config = _load_config(args)
    validate_result = validate_repository(config)
    for issue in validate_result.issues:
        _print_issue(issue)
    print(
        f"Validation: {len(validate_result.errors)} error(s), "
        f"{len(validate_result.warnings)} warning(s)"
    )
    if not validate_result.ok:
        return 1

    if not args.skip_tests:
        try:
            run = run_tests(
                config,
                sigma_binary=args.sigma or resolve_sigma_binary(),
                rule_filter=args.rule or None,
            )
        except RunnerError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        if args.junit:
            write_junit(Path(args.junit), run)
        for result in run.failures:
            print(f"FAIL  {result.rule_path} :: {result.case_name}")
            if result.error:
                print(f"      error: {result.error}")
        print(f"Fixture tests: {run.total - len(run.failures)}/{run.total} passed")
        if not run.passed:
            return 1

    if not args.skip_compile:
        try:
            compile_status = _compile_and_print(config, _target_names(args))
        except CompileConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
    else:
        compile_status = 0

    rules, _ = load_rules(config.rules_dir)
    manifest: dict[str, Any] | None = None
    manifest_path = config.build_dir / "compile" / "manifest.json"
    if not args.skip_compile and manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            manifest = None
    outputs = write_coverage(
        config,
        collect_coverage(rules),
        targets=target_summary_from_manifest(manifest),
    )
    print(f"Coverage layer: {outputs['layer_path']}")
    return compile_status


def _cmd_upstream(args: argparse.Namespace) -> int:
    config = _load_config(args)
    local_rules, local_errors = load_rules(config.rules_dir)
    if local_errors:
        for rel_path, message in local_errors:
            print(f"ERROR {rel_path}: {message}", file=sys.stderr)
        return 1
    upstream_dir = Path(args.upstream).expanduser().resolve()
    if not upstream_dir.is_dir():
        print(f"error: upstream rules directory not found: {upstream_dir}", file=sys.stderr)
        return 1
    upstream_rules, upstream_errors = load_rules(upstream_dir)
    if upstream_errors:
        print(
            f"warning: {len(upstream_errors)} upstream YAML file(s) could not be parsed; "
            "they were skipped",
            file=sys.stderr,
        )
    if not upstream_rules:
        print("error: no upstream Sigma rules were loaded", file=sys.stderr)
        return 1
    report = compare_rules(local_rules, upstream_rules)
    out_dir = Path(args.out_dir) if args.out_dir else config.build_dir / "upstream"
    outputs = write_report(report, out_dir)
    print(build_markdown(report))
    print(f"JSON: {outputs['json']}")
    if args.fail_on_updates and report["summary"]["updates_available"]:
        print(
            f"error: {report['summary']['updates_available']} upstream update(s) need review",
            file=sys.stderr,
        )
        return 1
    return 0


def _cmd_health(args: argparse.Namespace) -> int:
    config = _load_config(args)
    try:
        report = run_health(
            config,
            live=args.live,
            target_names=_target_names(args),
            state_path=Path(args.state) if args.state else None,
        )
    except HealthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    out_dir = Path(args.out_dir) if args.out_dir else config.build_dir / "health"
    outputs = write_health_report(report, out_dir)
    print(build_health_markdown(report))
    print(f"JSON: {outputs['json']}")
    return 0 if report["summary"].get("fail", 0) == 0 else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    config = _load_config(args)
    results = check_targets(config, target_names=_target_names(args))
    for result in results:
        status = "OK" if result.ok else "FAIL"
        print(f"{status:4}  {result.target}: {result.message}")
        if result.binary:
            print(f"      sigma binary: {result.binary}")
    return 0 if all(result.ok for result in results) else 1


def _cmd_deploy(args: argparse.Namespace) -> int:
    config = _load_config(args)
    try:
        report = deploy(
            config,
            args.target,
            dry_run=args.dry_run,
            manifest_path=Path(args.manifest) if args.manifest else None,
        )
    except DeployError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(report.message)
    for action in report.actions:
        print(f"  {action}")
    if report.dry_run:
        print("Dry run only; re-run without --dry-run and provide credentials to deploy.")
    elif report.skipped:
        print(
            f"Result: {report.created} created, {report.updated} updated, "
            f"{report.skipped} skipped, {report.failed} failed"
        )
    else:
        print(f"Result: {report.created} created, {report.updated} updated, {report.failed} failed")
    return 0 if report.success else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="detops",
        description=(
            "Sigma-first Detection-as-Code validation, testing, compilation and deployment."
        ),
    )
    parser.add_argument("--version", action="version", version=f"detops {__version__}")
    parser.add_argument(
        "--config",
        help="path to detops.yml (default: walk up from the current directory)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser(
        "validate", help="validate rule metadata, policy, and fixtures"
    )
    validate.add_argument("--json", action="store_true", help="emit JSON instead of text")
    validate.set_defaults(func=_cmd_validate)

    test = subparsers.add_parser("test", help="run fixture tests with sigma match")
    test.add_argument("--sigma", help="path to the sigma executable (default: sigma)")
    test.add_argument("--rule", help="only tests for rules whose path matches this glob/substring")
    test.add_argument("--case", help="only cases whose name contains this text")
    test.add_argument("--junit", help="write JUnit XML to this path")
    test.add_argument("--json", action="store_true", help="also print results as JSON")
    test.add_argument("--verbose", "-v", action="store_true", help="print every case")
    test.set_defaults(func=_cmd_test)

    compile_parser = subparsers.add_parser("compile", help="compile rules for each target")
    compile_parser.add_argument(
        "--target",
        action="append",
        help="target name (repeatable or comma-separated; default: all)",
    )
    compile_parser.set_defaults(func=_cmd_compile)

    coverage = subparsers.add_parser("coverage", help="write ATT&CK coverage reports")
    coverage.add_argument("--out-dir", help="output directory (default: build/coverage)")
    coverage.set_defaults(func=_cmd_coverage)

    build = subparsers.add_parser("build", help="validate, test, compile, and report coverage")
    build.add_argument(
        "--target", action="append", help="target name (repeatable or comma-separated)"
    )
    build.add_argument("--sigma", help="path to the sigma executable used for tests")
    build.add_argument("--rule", help="only test rules matching this glob/substring")
    build.add_argument("--junit", help="write JUnit XML for fixture tests")
    build.add_argument("--skip-tests", action="store_true")
    build.add_argument("--skip-compile", action="store_true")
    build.set_defaults(func=_cmd_build)

    doctor = subparsers.add_parser("doctor", help="check Sigma binaries, backends and pipelines")
    doctor.add_argument("--target", action="append", help="target name (repeatable; default: all)")
    doctor.set_defaults(func=_cmd_doctor)

    health = subparsers.add_parser(
        "health", help="run offline health checks, optionally with live Splunk/Elastic probes"
    )
    health.add_argument(
        "--live",
        action="store_true",
        help="query live Splunk/Elastic data using SPLUNK_* or ELASTIC_* environment variables",
    )
    health.add_argument("--target", action="append", help="target name (repeatable; default: all)")
    health.add_argument(
        "--state",
        help="health state file for volume baselines and schema drift (default: health.state_file)",
    )
    health.add_argument("--out-dir", help="output directory (default: build/health)")
    health.set_defaults(func=_cmd_health)

    upstream = subparsers.add_parser(
        "upstream", help="compare curated rules with an upstream SigmaHQ rules checkout"
    )
    upstream.add_argument(
        "--upstream", required=True, help="path to the upstream SigmaHQ 'rules' directory"
    )
    upstream.add_argument("--out-dir", help="output directory (default: build/upstream)")
    upstream.add_argument(
        "--fail-on-updates",
        action="store_true",
        help="exit 1 when a newer upstream rule date is found",
    )
    upstream.set_defaults(func=_cmd_upstream)

    deploy_parser = subparsers.add_parser("deploy", help="deploy compiled rules to a target")
    deploy_parser.add_argument("target", help="target name (splunk or elastic)")
    deploy_parser.add_argument(
        "--dry-run", action="store_true", help="show actions, send no requests"
    )
    deploy_parser.add_argument("--manifest", help="path to compiled manifest.json")
    deploy_parser.set_defaults(func=_cmd_deploy)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    except SigmaError as exc:
        print(f"sigma error: {exc}", file=sys.stderr)
        return 1

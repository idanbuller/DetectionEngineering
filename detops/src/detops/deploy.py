"""Deploy compiled detections to Splunk and Elastic using their native APIs."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import quote

import requests

from .compiler import DEFAULT_SAVEDSEARCH_SCHEDULE
from .config import Config

ELASTIC_IMPORT_PATH = "/api/detection_engine/rules/_import"
TRUTHY = {"1", "true", "yes", "on"}


class DeployError(RuntimeError):
    """Raised when a deployment cannot be prepared or the target rejects it."""


@dataclass
class DeployReport:
    target: str
    dry_run: bool
    planned: int = 0
    created: int = 0
    updated: int = 0
    failed: int = 0
    actions: list[str] = field(default_factory=list)
    message: str = ""

    @property
    def success(self) -> bool:
        return self.failed == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "dry_run": self.dry_run,
            "planned": self.planned,
            "created": self.created,
            "updated": self.updated,
            "failed": self.failed,
            "actions": self.actions,
            "message": self.message,
        }


def _load_manifest(config: Config, manifest_path: Path | None) -> dict[str, Any]:
    path = manifest_path or (config.build_dir / "compile" / "manifest.json")
    if not path.is_file():
        raise DeployError(f"compiled manifest not found: {path}. Run 'detops compile' first.")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DeployError(f"could not read manifest {path}: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("targets"), dict):
        raise DeployError(f"manifest {path} has an unexpected shape")
    return manifest


def _target_manifest(manifest: dict[str, Any], target: str) -> dict[str, Any]:
    value = manifest["targets"].get(target)
    if not isinstance(value, dict):
        raise DeployError(f"target '{target}' is not present in the compiled manifest")
    return value


def _compiled_entries(target_manifest: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        entry
        for entry in target_manifest.get("rules", [])
        if entry.get("status") == "compiled" and entry.get("query")
    ]


def _response_excerpt(response: Any) -> str:
    try:
        text = response.text
    except Exception:  # pragma: no cover - unusual response object
        text = ""
    text = text or ""
    return text[:800] + ("..." if len(text) > 800 else "")


def _require_env(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise DeployError(f"missing required environment variable: {name}")
    return value


def _verify_from_env(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() not in TRUTHY


def deploy_splunk(
    config: Config,
    target_name: str,
    *,
    dry_run: bool,
    manifest_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    session: Any | None = None,
) -> DeployReport:
    environment = env if env is not None else os.environ
    manifest = _load_manifest(config, manifest_path)
    target = config.targets.get(target_name)
    if target is None:
        raise DeployError(f"unknown target: {target_name}")
    if target.backend != "splunk" or target.artifact != "splunk_savedsearches":
        raise DeployError(
            f"target '{target_name}' is not a Splunk saved-search target "
            "(backend: splunk, artifact: splunk_savedsearches)"
        )
    target_manifest = _target_manifest(manifest, target_name)
    entries = _compiled_entries(target_manifest)
    if not entries:
        raise DeployError(f"manifest has no compiled rules for '{target_name}'")
    if target_manifest.get("error"):
        raise DeployError(
            f"target '{target_name}' failed during compilation: {target_manifest['error']}"
        )

    schedule = {**DEFAULT_SAVEDSEARCH_SCHEDULE, **target_manifest.get("schedule", {})}
    enabled = bool(target_manifest.get("enabled", target.enabled))
    report = DeployReport(target=target_name, dry_run=dry_run, planned=len(entries))
    actions: list[dict[str, str]] = []
    for entry in entries:
        name = f"detops_{entry.get('id') or 'rule'}"
        description = f"{entry.get('title', '')} - {entry.get('description', '')}".strip(" -")
        data = {
            "name": name,
            "search": str(entry["query"]),
            "description": description,
            "disabled": "0" if enabled else "1",
            "is_scheduled": "1",
            "cron_schedule": str(schedule.get("cron", "*/5 * * * *")),
            "dispatch.earliest_time": str(schedule.get("earliest", "-10m")),
            "dispatch.latest_time": str(schedule.get("latest", "now")),
        }
        actions.append({"name": name, "data": data})

    if dry_run:
        report.actions = [f"would upsert saved search {item['name']}" for item in actions]
        report.message = "Dry run: no Splunk requests were sent."
        return report

    base_url = _require_env(environment, "SPLUNK_URL").rstrip("/")
    owner = environment.get("SPLUNK_OWNER", "nobody").strip() or "nobody"
    app = environment.get("SPLUNK_APP", "search").strip() or "search"
    verify = _verify_from_env(environment, "SPLUNK_INSECURE")
    token = environment.get("SPLUNK_TOKEN", "").strip()
    auth: tuple[str, str] | None = None
    if token:
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    else:
        username = environment.get("SPLUNK_USERNAME", "").strip()
        password = environment.get("SPLUNK_PASSWORD", "")
        if not username or not password:
            raise DeployError(
                "missing required environment variable: SPLUNK_TOKEN "
                "(or SPLUNK_USERNAME and SPLUNK_PASSWORD for a local/lab instance)"
            )
        headers = {"Accept": "application/json"}
        auth = (username, password)
    collection_url = (
        f"{base_url}/servicesNS/{quote(owner, safe='')}/{quote(app, safe='')}/saved/searches"
    )
    http = session or requests.Session()
    for item in actions:
        item_url = f"{collection_url}/{quote(item['name'], safe='')}"
        try:
            response = http.get(
                item_url,
                headers=headers,
                auth=auth,
                params={"output_mode": "json"},
                timeout=30,
                verify=verify,
            )
            if response.status_code == 404:
                created = http.post(
                    collection_url,
                    headers=headers,
                    auth=auth,
                    data=item["data"],
                    timeout=30,
                    verify=verify,
                )
                if created.status_code >= 400:
                    raise DeployError(
                        f"Splunk rejected create for {item['name']} "
                        f"({created.status_code}): {_response_excerpt(created)}"
                    )
                report.created += 1
                report.actions.append(f"created {item['name']}")
            elif response.status_code >= 400:
                raise DeployError(
                    f"Splunk lookup failed for {item['name']} "
                    f"({response.status_code}): {_response_excerpt(response)}"
                )
            else:
                # The item endpoint updates an existing saved search. Sending `name` here
                # makes Splunk interpret the request as a create and return HTTP 409.
                update_data = {key: value for key, value in item["data"].items() if key != "name"}
                updated = http.post(
                    item_url,
                    headers=headers,
                    auth=auth,
                    data=update_data,
                    timeout=30,
                    verify=verify,
                )
                if updated.status_code >= 400:
                    raise DeployError(
                        f"Splunk rejected update for {item['name']} "
                        f"({updated.status_code}): {_response_excerpt(updated)}"
                    )
                report.updated += 1
                report.actions.append(f"updated {item['name']}")
        except requests.RequestException as exc:
            report.failed += 1
            raise DeployError(f"Splunk request failed for {item['name']}: {exc}") from exc
    report.message = (
        f"Upserted {report.created + report.updated} saved search(es) "
        f"({report.created} created, {report.updated} updated)."
    )
    return report


def deploy_elastic(
    config: Config,
    target_name: str,
    *,
    dry_run: bool,
    manifest_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    session: Any | None = None,
) -> DeployReport:
    environment = env if env is not None else os.environ
    manifest = _load_manifest(config, manifest_path)
    target = config.targets.get(target_name)
    if target is None:
        raise DeployError(f"unknown target: {target_name}")
    if target.backend != "eql" or target.artifact != "elastic_siem_ndjson":
        raise DeployError(
            f"target '{target_name}' is not an Elastic NDJSON target "
            "(backend: eql, artifact: elastic_siem_ndjson)"
        )
    target_manifest = _target_manifest(manifest, target_name)
    entries = _compiled_entries(target_manifest)
    if not entries:
        raise DeployError(f"manifest has no compiled rules for '{target_name}'")
    if target_manifest.get("error"):
        raise DeployError(
            f"target '{target_name}' failed during compilation: {target_manifest['error']}"
        )
    artifacts = target_manifest.get("artifacts", [])
    artifact_file = next((item for item in artifacts if item.endswith(".ndjson")), None)
    if not artifact_file:
        raise DeployError(
            f"no Elastic NDJSON artifact is listed in the manifest for '{target_name}'"
        )
    artifact_path = config.build_dir / artifact_file
    if not artifact_path.is_file():
        raise DeployError(f"Elastic artifact not found: {artifact_path}")
    try:
        payload = artifact_path.read_bytes()
    except OSError as exc:
        raise DeployError(f"could not read Elastic artifact {artifact_path}: {exc}") from exc

    report = DeployReport(target=target_name, dry_run=dry_run, planned=len(entries))
    if dry_run:
        report.actions = [f"would import {entry.get('title', '')}" for entry in entries]
        report.message = "Dry run: no Kibana requests were sent."
        return report

    kibana_url = _require_env(environment, "KIBANA_URL").rstrip("/")
    api_key = _require_env(environment, "KIBANA_API_KEY")
    space = environment.get("KIBANA_SPACE", "").strip()
    base_url = f"{kibana_url}/s/{quote(space, safe='')}" if space else kibana_url
    verify = _verify_from_env(environment, "KIBANA_INSECURE")
    headers = {
        "Authorization": f"ApiKey {api_key}",
        "kbn-xsrf": "true",
    }
    http = session or requests.Session()
    try:
        response = http.post(
            f"{base_url}{ELASTIC_IMPORT_PATH}",
            headers=headers,
            params={"overwrite": "true"},
            files={"file": (artifact_path.name, payload, "application/x-ndjson")},
            timeout=120,
            verify=verify,
        )
    except requests.RequestException as exc:
        raise DeployError(f"Kibana import request failed: {exc}") from exc
    if response.status_code >= 400:
        raise DeployError(
            f"Kibana rejected the rule import ({response.status_code}): "
            f"{_response_excerpt(response)}"
        )
    report.updated = len(entries)
    report.actions = [f"imported {entry.get('title', '')}" for entry in entries]
    report.message = f"Imported {len(entries)} rule(s) with overwrite=true."
    return report


def deploy(
    config: Config,
    target_name: str,
    *,
    dry_run: bool = False,
    manifest_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    session: Any | None = None,
) -> DeployReport:
    target = config.targets.get(target_name)
    if target is None:
        raise DeployError(f"unknown target: {target_name}")
    if target.name.startswith("splunk") or target.backend == "splunk":
        return deploy_splunk(
            config,
            target_name,
            dry_run=dry_run,
            manifest_path=manifest_path,
            env=env,
            session=session,
        )
    if target.backend == "eql":
        return deploy_elastic(
            config,
            target_name,
            dry_run=dry_run,
            manifest_path=manifest_path,
            env=env,
            session=session,
        )
    raise DeployError(
        f"no native deploy adapter is implemented for target '{target_name}' "
        f"(backend: {target.backend}). Build and publish its artifacts instead."
    )

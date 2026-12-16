from __future__ import annotations

import json

import pytest

from conftest import RULE_ID
from detops.deploy import DeployError, deploy_elastic, deploy_splunk, deploy_wazuh

ENTRY = {
    "status": "compiled",
    "id": RULE_ID,
    "title": "Test Encoded PowerShell",
    "description": "Detects a test command.",
    "query": "index=test CommandLine=* -enc *",
}


class FakeResponse:
    def __init__(self, status_code: int, text: str = "{}"):
        self.status_code = status_code
        self.text = text

    def json(self) -> dict:
        return json.loads(self.text)


class FakeSession:
    def __init__(self, get_status: int = 200):
        self.get_status = get_status
        self.calls: list[tuple[str, str, dict]] = []

    def get(self, url: str, **kwargs):
        self.calls.append(("GET", url, kwargs))
        return FakeResponse(self.get_status)

    def post(self, url: str, **kwargs):
        self.calls.append(("POST", url, kwargs))
        return FakeResponse(200)


class NoNetworkSession:
    def get(self, *args, **kwargs):  # pragma: no cover - asserted not to be called
        raise AssertionError("network must not be used in a dry run")

    def post(self, *args, **kwargs):  # pragma: no cover - asserted not to be called
        raise AssertionError("network must not be used in a dry run")


def _manifest(config, target: str, *, artifacts: list[str] | None = None) -> None:
    path = config.build_dir / "compile" / "manifest.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "schema_version": 1,
        "rules": [],
        "targets": {
            target: {
                "rules": [ENTRY],
                "enabled": True,
                "schedule": {"cron": "*/10 * * * *", "earliest": "-15m", "latest": "now"},
                "error": None,
                "artifacts": artifacts or [],
            }
        },
    }
    path.write_text(json.dumps(doc), encoding="utf-8")


def test_splunk_dry_run_sends_nothing(repo) -> None:
    config = repo.load()
    _manifest(config, "splunk")
    report = deploy_splunk(config, "splunk", dry_run=True, env={}, session=NoNetworkSession())
    assert report.success
    assert report.planned == 1
    assert report.created == report.updated == 0
    assert report.actions == [f"would upsert saved search detops_{RULE_ID}"]


def test_splunk_creates_then_updates(repo) -> None:
    config = repo.load()
    _manifest(config, "splunk")
    create_session = FakeSession(get_status=404)
    report = deploy_splunk(
        config,
        "splunk",
        dry_run=False,
        env={"SPLUNK_URL": "https://splunk.example:8089", "SPLUNK_TOKEN": "token"},
        session=create_session,
    )
    assert report.created == 1
    assert report.updated == 0
    assert [call[0] for call in create_session.calls] == ["GET", "POST"]
    method, url, kwargs = create_session.calls[1]
    assert url == "https://splunk.example:8089/servicesNS/nobody/search/saved/searches"
    assert kwargs["data"]["name"] == f"detops_{RULE_ID}"
    assert kwargs["data"]["search"] == ENTRY["query"]
    assert kwargs["data"]["cron_schedule"] == "*/10 * * * *"
    assert kwargs["headers"]["Authorization"] == "Bearer token"

    update_session = FakeSession(get_status=200)
    report = deploy_splunk(
        config,
        "splunk",
        dry_run=False,
        env={"SPLUNK_URL": "https://splunk.example:8089/", "SPLUNK_TOKEN": "token"},
        session=update_session,
    )
    assert report.updated == 1
    assert update_session.calls[1][1].endswith(f"/saved/searches/detops_{RULE_ID}")
    assert "name" not in update_session.calls[1][2]["data"]
    assert update_session.calls[1][2]["data"]["search"] == ENTRY["query"]


def test_splunk_basic_auth_when_token_absent(repo) -> None:
    config = repo.load()
    _manifest(config, "splunk")
    session = FakeSession(get_status=404)
    report = deploy_splunk(
        config,
        "splunk",
        dry_run=False,
        env={
            "SPLUNK_URL": "https://splunk.example:8089",
            "SPLUNK_USERNAME": "admin",
            "SPLUNK_PASSWORD": "secret",
        },
        session=session,
    )
    assert report.created == 1
    assert session.calls[0][2]["auth"] == ("admin", "secret")
    assert "Authorization" not in session.calls[0][2]["headers"]


def test_splunk_requires_credentials(repo) -> None:
    config = repo.load()
    _manifest(config, "splunk")
    with pytest.raises(DeployError, match="SPLUNK_URL"):
        deploy_splunk(config, "splunk", dry_run=False, env={}, session=NoNetworkSession())


def _elastic_config(repo):
    repo.write_config(
        targets={
            "elastic": {
                "backend": "eql",
                "pipelines": [],
                "artifact": "elastic_siem_ndjson",
                "index_patterns": ["logs-*"],
            }
        }
    )
    return repo.load()


def test_elastic_import_and_dry_run(repo) -> None:
    config = _elastic_config(repo)
    artifact = config.build_dir / "compile/elastic/detection-rules.ndjson"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text('{"rule_id":"x"}\n', encoding="utf-8")
    _manifest(config, "elastic", artifacts=["compile/elastic/detection-rules.ndjson"])

    dry = deploy_elastic(config, "elastic", dry_run=True, env={}, session=NoNetworkSession())
    assert dry.planned == 1
    assert dry.actions == ["would import Test Encoded PowerShell"]

    session = FakeSession()
    report = deploy_elastic(
        config,
        "elastic",
        dry_run=False,
        env={"KIBANA_URL": "https://kibana.example", "KIBANA_API_KEY": "secret"},
        session=session,
    )
    assert report.updated == 1
    assert [call[0] for call in session.calls] == ["GET", "POST"]
    method, url, kwargs = session.calls[1]
    assert method == "POST"
    assert url == "https://kibana.example/api/detection_engine/rules/_import"
    assert kwargs["params"] == {"overwrite": "true"}
    assert kwargs["headers"]["Authorization"] == "ApiKey secret"
    assert kwargs["headers"]["kbn-xsrf"] == "true"
    assert kwargs["files"]["file"][0] == "detection-rules.ndjson"


def test_elastic_import_reports_summary_counts(repo) -> None:
    config = _elastic_config(repo)
    artifact = config.build_dir / "compile/elastic/detection-rules.ndjson"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text('{"rule_id":"x"}\n', encoding="utf-8")
    _manifest(config, "elastic", artifacts=["compile/elastic/detection-rules.ndjson"])

    class ImportSession(FakeSession):
        def post(self, url: str, **kwargs):
            self.calls.append(("POST", url, kwargs))
            return FakeResponse(
                200,
                json.dumps(
                    {
                        "success": True,
                        "success_count": 1,
                        "rules_count": 1,
                        "errors": [],
                        "rules_summary": {
                            "created": 1,
                            "updated": 0,
                            "skipped": 0,
                            "failed": 0,
                        },
                    }
                ),
            )

    report = deploy_elastic(
        config,
        "elastic",
        dry_run=False,
        env={"KIBANA_URL": "https://kibana.example", "KIBANA_API_KEY": "secret"},
        session=ImportSession(get_status=404),
    )
    assert report.created == 1
    assert report.updated == 0
    assert report.failed == 0
    assert "1 created" in report.message


def test_elastic_import_errors_are_not_silent(repo) -> None:
    config = _elastic_config(repo)
    artifact = config.build_dir / "compile/elastic/detection-rules.ndjson"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text('{"rule_id":"x"}\n', encoding="utf-8")
    _manifest(config, "elastic", artifacts=["compile/elastic/detection-rules.ndjson"])

    class ImportSession(FakeSession):
        def post(self, url: str, **kwargs):
            self.calls.append(("POST", url, kwargs))
            return FakeResponse(
                200,
                json.dumps(
                    {
                        "success": False,
                        "success_count": 0,
                        "rules_count": 1,
                        "errors": [{"message": "bad rule"}],
                        "rules_summary": {
                            "created": 0,
                            "updated": 0,
                            "skipped": 0,
                            "failed": 1,
                        },
                    }
                ),
            )

    report = deploy_elastic(
        config,
        "elastic",
        dry_run=False,
        env={"KIBANA_URL": "https://kibana.example", "KIBANA_API_KEY": "secret"},
        session=ImportSession(get_status=404),
    )
    assert report.failed == 1
    assert not report.success
    assert "bad rule" in report.message


def test_elastic_requires_artifact(repo) -> None:
    config = _elastic_config(repo)
    _manifest(config, "elastic", artifacts=[])
    with pytest.raises(DeployError, match="no Elastic NDJSON artifact"):
        deploy_elastic(config, "elastic", dry_run=True, env={}, session=NoNetworkSession())


def _wazuh_config(repo):
    repo.write_config(
        targets={
            "wazuh": {
                "backend": "wazuh",
                "pipelines": [],
                "artifact": "wazuh_rules_xml",
            }
        }
    )
    return repo.load()


class WazuhSession:
    def __init__(self, *, upload_status: int = 200, restart_status: int = 202):
        self.calls: list[tuple[str, str, dict]] = []
        self.upload_status = upload_status
        self.restart_status = restart_status

    def get(self, url: str, **kwargs):
        self.calls.append(("GET", url, kwargs))
        return FakeResponse(200, json.dumps({"data": {"token": "jwt"}}))

    def put(self, url: str, **kwargs):
        self.calls.append(("PUT", url, kwargs))
        if "/rules/files/" in url:
            return FakeResponse(self.upload_status, json.dumps({"error": 0}))
        return FakeResponse(self.restart_status, json.dumps({"error": 0}))


def test_wazuh_upload_and_restart(repo) -> None:
    config = _wazuh_config(repo)
    artifact = config.build_dir / "compile/wazuh/detops_rules.xml"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text('<group name="detops,"><rule id="1"/></group>\n', encoding="utf-8")
    _manifest(config, "wazuh", artifacts=["compile/wazuh/detops_rules.xml"])

    dry = deploy_wazuh(config, "wazuh", dry_run=True, env={}, session=NoNetworkSession())
    assert dry.actions == ["would upload detops_rules.xml and restart the Wazuh manager"]

    session = WazuhSession()
    report = deploy_wazuh(
        config,
        "wazuh",
        dry_run=False,
        env={
            "WAZUH_URL": "https://wazuh.example:55000",
            "WAZUH_USERNAME": "wazuh",
            "WAZUH_PASSWORD": "secret",
        },
        session=session,
    )
    assert report.updated == 1
    assert [call[0] for call in session.calls] == ["GET", "PUT", "PUT"]
    auth = session.calls[0][2]
    assert auth["auth"] == ("wazuh", "secret")
    upload_method, upload_url, upload = session.calls[1]
    assert upload_method == "PUT"
    assert upload_url == "https://wazuh.example:55000/rules/files/detops_rules.xml"
    assert upload["params"] == {"overwrite": "true"}
    assert upload["headers"]["Content-Type"] == "application/octet-stream"
    assert upload["headers"]["Authorization"] == "Bearer jwt"
    assert upload["data"].startswith(b"<group")
    restart_method, restart_url, restart = session.calls[2]
    assert restart_method == "PUT"
    assert restart_url == "https://wazuh.example:55000/manager/restart"
    assert restart["headers"]["Authorization"] == "Bearer jwt"


def test_wazuh_rejects_failed_upload(repo) -> None:
    config = _wazuh_config(repo)
    artifact = config.build_dir / "compile/wazuh/detops_rules.xml"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text('<group name="detops,"/>\n', encoding="utf-8")
    _manifest(config, "wazuh", artifacts=["compile/wazuh/detops_rules.xml"])
    session = WazuhSession(upload_status=400)
    with pytest.raises(DeployError, match="rejected the rule upload"):
        deploy_wazuh(
            config,
            "wazuh",
            dry_run=False,
            env={
                "WAZUH_URL": "https://wazuh.example:55000",
                "WAZUH_USERNAME": "wazuh",
                "WAZUH_PASSWORD": "secret",
            },
            session=session,
        )

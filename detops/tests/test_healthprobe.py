from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from detops.healthprobe import HealthProbeError, probe_elastic, probe_splunk
from detops.healthspec import load_sources

REPO_ROOT = Path(__file__).resolve().parents[2]


class FakeResponse:
    def __init__(self, status_code: int = 200, *, text: str = "", payload=None):
        self.status_code = status_code
        self.text = text
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("no JSON payload")
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)


def _windows_source():
    sources = load_sources(REPO_ROOT / "health" / "sources.yml")
    source = sources["windows_process_creation"]
    assert source.splunk is not None
    return source, source.splunk


def test_probe_splunk_parses_stats_and_sample() -> None:
    source, fields = _windows_source()
    latest_epoch = int(datetime(2025, 12, 31, 11, 55, tzinfo=timezone.utc).timestamp())
    stats = {
        "preview": False,
        "result": {
            "events": "100",
            "latest_ts": str(latest_epoch),
            "future_events": "0",
            "hosts": "3",
            "req_0": "100",
            "req_1": "100",
            "req_2": "100",
            "req_3": "90",
            "eventcodes": ["1"],
        },
    }
    sample = {
        "preview": False,
        "result": {
            "_time": str(latest_epoch),
            "process": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "cmdline": "powershell.exe -enc AAAA",
            "parent_process": "C:\\Windows\\explorer.exe",
            "process_name": "PowerShell.EXE",
            "host": "workstation-01",
        },
    }
    response1 = FakeResponse(text=json.dumps(stats) + "\n")
    response2 = FakeResponse(text=json.dumps(sample) + "\n")
    session = FakeSession([response1, response2])

    probe = probe_splunk(
        source,
        fields,
        env={
            "SPLUNK_URL": "https://splunk.example:8089/",
            "SPLUNK_TOKEN": "token",
        },
        session=session,
        window="24h",
        sample_size=5,
    )
    assert probe.events == 100
    assert probe.hosts == 3
    assert probe.future_events == 0
    assert probe.required_present == {
        "process": 100,
        "cmdline": 100,
        "parent_process": 100,
        "process_name": 90,
    }
    assert probe.eventcodes == ("1",)
    assert probe.sample_size == 1
    assert probe.observed_types["process"] == "string"
    assert probe.latest_timestamp == datetime(2025, 12, 31, 11, 55, tzinfo=timezone.utc)
    assert len(session.calls) == 2
    url, kwargs = session.calls[0]
    assert url == "https://splunk.example:8089/services/search/jobs/export"
    assert kwargs["headers"]["Authorization"] == "Bearer token"
    assert kwargs["data"]["earliest_time"] == "-24h"
    assert "| stats" in kwargs["data"]["search"]


def test_probe_splunk_reports_bad_search() -> None:
    source, fields = _windows_source()
    session = FakeSession([FakeResponse(400, text="search failed")])
    with pytest.raises(HealthProbeError) as excinfo:
        probe_splunk(
            source,
            fields,
            env={"SPLUNK_URL": "https://splunk.example:8089", "SPLUNK_TOKEN": "token"},
            session=session,
        )
    assert excinfo.value.code == "bad_request"


def test_probe_elastic_parses_aggregations_and_sample() -> None:
    source, _ = _windows_source()
    assert source.elastic is not None
    fields = source.elastic
    aggregate = {
        "hits": {"total": {"value": 50, "relation": "eq"}},
        "aggregations": {
            "latest": {"value_as_string": "2025-12-31T11:55:00.000Z"},
            "future": {"doc_count": 0},
            "hosts": {"value": 4},
            "req_0": {"doc_count": 50},
            "req_1": {"doc_count": 50},
            "req_2": {"doc_count": 50},
            "req_3": {"doc_count": 45},
            "eventcodes": {"buckets": [{"key": "1"}]},
        },
    }
    sample = {
        "hits": {
            "hits": [
                {
                    "_source": {
                        "process": {
                            "executable": "C:\\Windows\\System32\\cmd.exe",
                            "command_line": "cmd.exe /c whoami",
                            "parent": {"executable": "C:\\Windows\\explorer.exe"},
                            "pe": {"original_file_name": "cmd.exe"},
                        },
                        "host": {"name": "workstation-01"},
                    }
                }
            ]
        }
    }
    session = FakeSession([FakeResponse(payload=aggregate), FakeResponse(payload=sample)])
    probe = probe_elastic(
        source,
        fields,
        env={"ELASTIC_URL": "https://elastic.example:9200"},
        session=session,
        window="24h",
        sample_size=5,
    )
    assert probe.events == 50
    assert probe.hosts == 4
    assert probe.required_present == {
        "process.executable": 50,
        "process.command_line": 50,
        "process.parent.executable": 50,
        "process.pe.original_file_name": 45,
    }
    assert probe.eventcodes == ("1",)
    assert probe.sample_size == 1
    assert probe.observed_types["process.executable"] == "string"
    assert probe.latest_timestamp == datetime(2025, 12, 31, 11, 55, tzinfo=timezone.utc)
    url, kwargs = session.calls[0]
    assert "/logs-windows.sysmon_operational-*/_search" in url
    assert kwargs["json"]["track_total_hits"] is True
    assert "req_0" in kwargs["json"]["aggs"]
    bool_query = kwargs["json"]["query"]["bool"]["filter"]
    assert {"terms": {"event.code": ["1"]}} in bool_query


def test_probe_elastic_index_not_found() -> None:
    source, _ = _windows_source()
    assert source.elastic is not None
    payload = {
        "error": {"type": "index_not_found_exception", "reason": "no such index"},
        "status": 404,
    }
    session = FakeSession([FakeResponse(404, payload=payload)])
    with pytest.raises(HealthProbeError) as excinfo:
        probe_elastic(
            source,
            source.elastic,
            env={"ELASTIC_URL": "https://elastic.example:9200"},
            session=session,
        )
    assert excinfo.value.code == "index_not_found"


def test_probe_requires_environment() -> None:
    source, fields = _windows_source()
    with pytest.raises(HealthProbeError, match="SPLUNK_URL"):
        probe_splunk(source, fields, env={}, session=FakeSession([]))
    with pytest.raises(HealthProbeError, match="ELASTIC_URL"):
        assert source.elastic is not None
        probe_elastic(source, source.elastic, env={}, session=FakeSession([]))

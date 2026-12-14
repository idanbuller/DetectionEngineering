"""Target-specific live probes for detection health checks."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import quote

import requests

from .healthspec import SourceSpec, TargetFields

_TRUE = {"1", "true", "yes", "on"}
_INTERNAL_FIELDS = re.compile(
    r"^(_|date_|timeendpos|timestartpos|eventtype|punct|splunk_server|tag|linecount|index$)"
)


class HealthProbeError(RuntimeError):
    """Raised when a live Splunk or Elastic probe fails."""

    def __init__(self, message: str, *, code: str = "probe_error", status: int | None = None):
        super().__init__(message)
        self.code = code
        self.status = status


@dataclass(frozen=True)
class SourceProbe:
    events: int
    latest_timestamp: dt.datetime | None
    future_events: int
    hosts: int
    required_present: dict[str, int]
    eventcodes: tuple[str, ...]
    sample_size: int
    observed_types: dict[str, str]


def flatten_mapping(value: Mapping[str, Any], prefix: str = "") -> dict[str, Any]:
    """Flatten nested event objects into dotted field names."""

    result: dict[str, Any] = {}
    for key, item in value.items():
        name = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(item, Mapping):
            result.update(flatten_mapping(item, name))
        else:
            result[name] = item
    return result


def value_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    if isinstance(value, (dt.date, dt.datetime)):
        return "string"
    return type(value).__name__


def _verify(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() not in _TRUE


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _splunk_field(name: str) -> str:
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        return name
    escaped = name.replace("'", "\\'")
    return f"'{escaped}'"


def _splunk_event_codes(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, list):
        return tuple(str(item) for item in value)
    return (str(value),)


def _parse_datetime(value: Any, *, multiplier: float = 1.0) -> dt.datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return dt.datetime.fromtimestamp(float(value) * multiplier, tz=dt.timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    try:
        return dt.datetime.fromtimestamp(float(text) * multiplier, tz=dt.timezone.utc)
    except ValueError:
        pass
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def _http_json(response: Any, context: str) -> dict[str, Any]:
    try:
        payload = response.json()
    except Exception as exc:  # pragma: no cover - defensive against odd HTTP clients
        raise HealthProbeError(f"{context} returned non-JSON content") from exc
    if not isinstance(payload, dict):
        raise HealthProbeError(f"{context} returned an unexpected JSON document")
    return payload


def _splunk_request(
    session: Any,
    url: str,
    headers: dict[str, str],
    data: dict[str, Any],
    verify: bool,
    *,
    auth: tuple[str, str] | None = None,
    timeout: int = 60,
) -> requests.Response:
    try:
        return session.post(
            url, headers=headers, data=data, timeout=timeout, verify=verify, auth=auth
        )
    except requests.RequestException as exc:
        raise HealthProbeError(f"Splunk request failed: {exc}") from exc


def _splunk_results(response: Any) -> list[dict[str, Any]]:
    if response.status_code >= 400:
        raise HealthProbeError(
            f"Splunk search failed ({response.status_code}): {str(response.text)[:800]}",
            code="bad_request",
            status=response.status_code,
        )
    results: list[dict[str, Any]] = []
    for line in str(response.text).splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise HealthProbeError(f"Splunk returned non-JSON search output: {line[:200]}") from exc
        if isinstance(item, dict) and isinstance(item.get("result"), dict):
            results.append(item["result"])
    return results


def _splunk_env(
    env: Mapping[str, str],
) -> tuple[str, dict[str, str], bool, tuple[str, str] | None]:
    base = env.get("SPLUNK_URL", "").strip().rstrip("/")
    if not base:
        raise HealthProbeError("missing SPLUNK_URL for live Splunk health")
    headers = {"Accept": "application/json"}
    auth: tuple[str, str] | None = None
    token = env.get("SPLUNK_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    else:
        username = env.get("SPLUNK_USERNAME", "").strip()
        password = env.get("SPLUNK_PASSWORD", "")
        if not username or not password:
            raise HealthProbeError(
                "missing SPLUNK_TOKEN or SPLUNK_USERNAME/SPLUNK_PASSWORD for live Splunk health"
            )
        auth = (username, password)
    return base, headers, _verify(env, "SPLUNK_INSECURE"), auth


def probe_splunk(
    source: SourceSpec,
    fields: TargetFields,
    *,
    env: Mapping[str, str] | None = None,
    session: Any | None = None,
    window: str = "24h",
    sample_size: int = 10,
) -> SourceProbe:
    environment = env if env is not None else os.environ
    http = session or requests.Session()
    base, headers, verify, auth = _splunk_env(environment)
    endpoint = f"{base}/services/search/jobs/export"

    stat_fields = []
    for index, field in enumerate(fields.required):
        stat_fields.append(f"count(eval(isnotnull({_splunk_field(field)}))) as req_{index}")
    if fields.host:
        host_stat = f"dc({_splunk_field(fields.host)}) as hosts"
    else:
        host_stat = "0 as hosts"
    if fields.eventcode:
        eventcode_stat = f"values({_splunk_field(fields.eventcode)}) as eventcodes"
    else:
        eventcode_stat = ""
    search = (
        f"search {fields.filter} | stats count as events, max(_time) as latest_ts, "
        f"count(eval(_time > now())) as future_events {host_stat} "
        + " ".join(stat_fields)
        + (f" {eventcode_stat}" if eventcode_stat else "")
    )
    response = _splunk_request(
        http,
        endpoint,
        headers,
        {
            "search": search,
            "output_mode": "json",
            "earliest_time": f"-{window}",
            "latest_time": "now",
        },
        verify,
        auth=auth,
    )
    rows = _splunk_results(response)
    row = rows[-1] if rows else {}
    present = {field: _int(row.get(f"req_{index}")) for index, field in enumerate(fields.required)}

    sample_search = f"search {fields.filter} | head {sample_size}"
    sample_response = _splunk_request(
        http,
        endpoint,
        headers,
        {
            "search": sample_search,
            "output_mode": "json",
            "earliest_time": f"-{window}",
            "latest_time": "now",
        },
        verify,
        auth=auth,
    )
    sample_rows = _splunk_results(sample_response)
    observed: dict[str, str] = {}
    for sample in sample_rows:
        for field in fields.required:
            if field in sample and field not in observed:
                observed[field] = value_type(sample[field])
    return SourceProbe(
        events=_int(row.get("events")),
        latest_timestamp=_parse_datetime(row.get("latest_ts")),
        future_events=_int(row.get("future_events")),
        hosts=_int(row.get("hosts")),
        required_present=present,
        eventcodes=_splunk_event_codes(row.get("eventcodes")),
        sample_size=len(sample_rows),
        observed_types=observed,
    )


def _elastic_env(env: Mapping[str, str]) -> tuple[str, dict[str, str], bool]:
    base = env.get("ELASTIC_URL", "").strip().rstrip("/")
    if not base:
        raise HealthProbeError("missing ELASTIC_URL for live Elastic health")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    api_key = env.get("ELASTIC_API_KEY", "").strip()
    if api_key:
        headers["Authorization"] = f"ApiKey {api_key}"
    return base, headers, _verify(env, "ELASTIC_INSECURE")


def _elastic_error(response: Any, context: str) -> HealthProbeError:
    try:
        error = response.json().get("error", {})
        error_type = error.get("type", "") if isinstance(error, dict) else ""
        reason = error.get("reason", "") if isinstance(error, dict) else ""
    except Exception:  # pragma: no cover - defensive
        error_type, reason = "", ""
    code = "index_not_found" if error_type == "index_not_found_exception" else "bad_request"
    detail = f"{error_type}: {reason}".strip(": ") or str(response.text)[:500]
    return HealthProbeError(
        f"{context} failed ({response.status_code}): {detail}",
        code=code,
        status=response.status_code,
    )


def probe_elastic(
    source: SourceSpec,
    fields: TargetFields,
    *,
    env: Mapping[str, str] | None = None,
    session: Any | None = None,
    window: str = "24h",
    sample_size: int = 10,
) -> SourceProbe:
    environment = env if env is not None else os.environ
    http = session or requests.Session()
    base, headers, verify = _elastic_env(environment)
    assert fields.index is not None
    endpoint = f"{base}/{quote(fields.index, safe='*.,_-')}/_search"
    timestamp = fields.timestamp

    aggs: dict[str, Any] = {
        "latest": {"max": {"field": timestamp, "format": "strict_date_optional_time"}},
        "future": {"filter": {"range": {timestamp: {"gt": "now"}}}},
    }
    if fields.host:
        aggs["hosts"] = {"cardinality": {"field": fields.host}}
    for index, field in enumerate(fields.required):
        aggs[f"req_{index}"] = {"filter": {"exists": {"field": field}}}
    if fields.eventcode:
        aggs["eventcodes"] = {"terms": {"field": fields.eventcode, "size": 100}}

    filters: list[dict[str, Any]] = [{"range": {timestamp: {"gte": f"now-{window}", "lte": "now"}}}]
    if fields.eventcode and fields.expected_eventcodes:
        filters.append({"terms": {fields.eventcode: list(fields.expected_eventcodes)}})
    query = {"bool": {"filter": filters}}
    body = {
        "size": 0,
        "track_total_hits": True,
        "query": query,
        "aggs": aggs,
    }
    try:
        response = http.post(endpoint, headers=headers, json=body, timeout=60, verify=verify)
    except requests.RequestException as exc:
        raise HealthProbeError(f"Elasticsearch request failed: {exc}") from exc
    if response.status_code >= 400:
        raise _elastic_error(response, "Elasticsearch health search")
    payload = _http_json(response, "Elasticsearch health search")
    total = payload.get("hits", {}).get("total", 0)
    total_value = total.get("value", 0) if isinstance(total, dict) else total
    aggregations = payload.get("aggregations", {})
    latest = aggregations.get("latest", {})
    latest_value = latest.get("value_as_string") if isinstance(latest, dict) else None
    latest_timestamp = _parse_datetime(latest_value)
    if latest_timestamp is None and isinstance(latest, dict) and latest.get("value") is not None:
        latest_timestamp = _parse_datetime(latest["value"], multiplier=0.001)
    required_present = {
        field: _int(aggregations.get(f"req_{index}", {}).get("doc_count"))
        for index, field in enumerate(fields.required)
    }
    eventcodes: list[str] = []
    if fields.eventcode:
        for bucket in aggregations.get("eventcodes", {}).get("buckets", []):
            value = bucket.get("key_as_string", bucket.get("key"))
            if value is not None:
                eventcodes.append(str(value))
    hosts = _int(aggregations.get("hosts", {}).get("value"))
    future_events = _int(aggregations.get("future", {}).get("doc_count"))

    sample_body = {
        "size": sample_size,
        "_source": True,
        "query": query,
        "sort": [{timestamp: {"order": "desc", "unmapped_type": "date"}}],
    }
    try:
        sample_response = http.post(
            endpoint, headers=headers, json=sample_body, timeout=60, verify=verify
        )
    except requests.RequestException as exc:
        raise HealthProbeError(f"Elasticsearch sample request failed: {exc}") from exc
    if sample_response.status_code >= 400:
        raise _elastic_error(sample_response, "Elasticsearch health sample")
    sample_payload = _http_json(sample_response, "Elasticsearch health sample")
    sample_hits = sample_payload.get("hits", {}).get("hits", [])
    observed: dict[str, str] = {}
    for hit in sample_hits:
        source_fields = flatten_mapping(hit.get("_source", {}))
        for field in fields.required:
            if field in source_fields and field not in observed:
                observed[field] = value_type(source_fields[field])
    return SourceProbe(
        events=_int(total_value),
        latest_timestamp=latest_timestamp,
        future_events=future_events,
        hosts=hosts,
        required_present=required_present,
        eventcodes=tuple(eventcodes),
        sample_size=len(sample_hits),
        observed_types=observed,
    )


def probe_source(
    source: SourceSpec,
    backend: str,
    fields: TargetFields,
    *,
    env: Mapping[str, str] | None = None,
    session: Any | None = None,
    window: str = "24h",
    sample_size: int = 10,
) -> SourceProbe:
    if backend == "splunk":
        return probe_splunk(
            source,
            fields,
            env=env,
            session=session,
            window=window,
            sample_size=sample_size,
        )
    if backend in {"eql", "lucene", "esql", "elasticsearch"}:
        return probe_elastic(
            source,
            fields,
            env=env,
            session=session,
            window=window,
            sample_size=sample_size,
        )
    raise HealthProbeError(f"no live health probe for backend '{backend}'")

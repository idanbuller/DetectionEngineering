# Detection health checks

A rule can compile, have green fixtures, and still be useless: its index stopped receiving data,
a parser dropped the one field it needs, a lookup emptied, the saved search was disabled, or a
typoed field name silently returned zero results. The health layer makes those failures visible.

It is organised in the same three layers as the source slide:

- **Detection — this rule, on production data:** data died, logic died, the search is sick, the
  alert is sick.
- **Platform — the plane, not one rule:** can we even see the data; volume and silence; hosts and
  codes; time and scheduler.
- **Schema — only real after repeated observations:** contract drift is held for three consecutive
  runs before it opens.

The full list lives in [`health/catalog.yml`](../health/catalog.yml). Live source definitions and
field contracts live in [`health/sources.yml`](../health/sources.yml).

## What runs today

`detops health` runs offline checks by default and can add live Splunk/Elastic probes with
`--live`.

| Area | Check | Implementation |
|---|---|---|
| Detection — data died | `log_coverage` | Live events in the window vs `min_events` |
| | `ingestion_latency` | Newest event age vs `max_ingestion_latency` |
| | `parser_field_dead` | Target-side required fields present in enough events |
| | `sourcetype_exists` | Covered by `log_coverage` |
| Detection — logic died | `fields` | Covered by `parser_field_dead` |
| Detection — search is sick | `bad_requests` | Compile failures and failed live probe requests |
| | `disabled` | Manifest target `enabled` flag (informational when false) |
| Detection — alert is sick | `unrendered_tokens` | Unresolved `{{ }}`, `${ }`, `%{ }`, `<%` tokens in compiled queries |
| Platform | `meta_health` | Manifest, per-rule query files and native artifacts exist |
| | `index_health` | Elastic index-not-found responses |
| | `log_coverage` / `source_stopped` | Event volume in the window; source-stop is covered by `log_coverage` |
| | `volume_trend` | Change vs the previous live run with events |
| | `host_coverage` | Distinct hosts vs `min_hosts` |
| | `eventcode_coverage` | Expected event codes observed in the window |
| | `future_timestamps` | Events with timestamps in the future |
| Schema | `schema_contract` | Fixture events exercise required fields with the right types |
| | `today_sample` | The live probe returned a recent sample |
| | `silent` | A field is missing/mistyped but has not reached the consecutive-run threshold |
| | `new_drift` | The field just reached the threshold |
| | `open_drift` | A confirmed drift is still present |
| | `resolved_drift` | A previously observed drift recovered |

Everything else in the slide is catalogued in `health/catalog.yml` as `cataloged` (not yet
executed) or linked to a `covered_by` check. The catalog is deliberately honest: a check appears
under **implemented** only when `detops health` produces that result.

### Slide-to-engine coverage

| Slide area | Slide checks not executed directly today (catalogued) |
|---|---|
| Detection / Data died | `cribl_field_drop` |
| Detection / Logic died | `field_cardinality`, `field_value_mismatch`, `field_value_drift`, `eventtype_tags`, `event_filter_excludes`, `filter_regex_dead`, `macro_lookup`, `macro_definition`, `lookup_match_rate`, `datamodel_acceleration` |
| Detection / Search is sick | `runtime_performance`, `scheduler_skips`, `schedule_window` |
| Detection / Alert is sick | `dead_silence`, `rule_action`, `notable_trend`, `suppression`, `throttle_effectiveness`, `throttle_sanity` |
| Platform / Can we even see | `index_health` for Splunk (Elastic is implemented) |
| Platform / Hosts and codes | `host_drift`, `host_missing_event`, `eventtype_freshness` |
| Platform / Time and scheduler | `sourcetype_latency`, `event_time_extracted`, `scheduler_starvation` |
| Schema | all five slide checks are implemented, plus `schema_contract` for fixtures |

The catalog is a roadmap as much as documentation. Adding an executed check means adding an
entry to the engine and a result, not just a row here.

## Offline checks

Offline checks need no credentials and run in the PR gate, the daily gate and the CD build.

```bash
detops health
```

Files written:

- `build/health/health.json` — machine-readable results and the catalog view
- `build/health/health.md` — Markdown summary, appended to GitHub job summaries

`detops health` exits 1 when any check has status `fail`. Warnings and informational results do
not fail the build.

Offline checks include:

- each rule maps to exactly one health source;
- each source's `fixture_contract` fields appear in its fixture events with the expected types;
- the compiled manifest exists and every compiled rule has a query file, and every native
  artifact exists;
- no target or rule failed to compile;
- compiled queries contain no unresolved template tokens;
- targets configured `enabled: false` are reported as informational, not failures.

The starter targets are disabled on purpose. Set `enabled: true` in `detops.yml` only after you
have tuned the rules, otherwise live health will keep reporting that deployment leaves rules
disabled.

## Live checks

```bash
export SPLUNK_URL="https://splunk.example.com:8089"
export SPLUNK_TOKEN="..."       # or SPLUNK_USERNAME / SPLUNK_PASSWORD
export SPLUNK_INSECURE=false    # true only for a lab certificate

detops health --live --target splunk

export ELASTIC_URL="https://elastic.example.com:9200"
export ELASTIC_API_KEY="..."    # optional if security is disabled
detops health --live --target elastic
```

Splunk uses the management search API (`/services/search/jobs/export`), not the deployed saved
searches. Elastic uses `_search` on the source's index patterns. That means health can run even
when the rules are disabled, while you are still tuning them.

For each source and target, the probe collects:

- event count in `health.window`;
- newest event timestamp;
- count of future events;
- distinct host count;
- required-field presence counts;
- expected event codes (where configured);
- a small recent sample, with observed field types.

Splunk source filters can include `EventCode`; Elastic uses `event.code` as an additional terms
filter when `eventcodes` are configured. That is how process-creation and registry events in the
same Sysmon index/data stream are separated. Their field names come from the target pipeline in
`health/sources.yml`; if you change the pipeline, change the source definition and its contract.

### Splunk field extraction

The Splunk probe assumes the fields in `health/sources.yml` are extracted in the search results.
For HEC JSON or JSON-based inputs, configure `KV_MODE=json` (or equivalent) for those sourcetypes
in your Splunk app. The local validation harness sends JSON fields under a sourcetype whose
fields Splunk extracted, and the live validation below was executed against Splunk 10.6.2.5.

### Thresholds and state

All thresholds live in `detops.yml`:

```yaml
health:
  sources_file: health/sources.yml
  window: 24h
  min_events: 1
  max_ingestion_latency: 30m
  required_field_threshold: 0.99
  max_future_events: 0
  min_hosts: 1
  volume_drop_percent: 50
  volume_spike_percent: 200
  schema_drift_runs: 3
  sample_size: 10
  state_file: build/health/state.json
```

`volume_trend` stores the last volume per target/source after a run with events. The first
successful run records a baseline and is informational. A later drop at or beyond
`volume_drop_percent` fails; a rise at or beyond `volume_spike_percent` warns. Zero-event runs
do not overwrite the baseline, so a short outage is still compared with the last healthy volume
once data returns.

### Schema drift: three consecutive runs

For each required target field, the probe compares presence and sample type against the source
contract. A problem is tracked in the state file:

- first/second miss: `silent` (informational, pending);
- third consecutive miss: `new_drift` (fail) and the field becomes `open`;
- later misses while open: `open_drift` (fail);
- recovery: `resolved_drift` (informational) and the record is removed.

The threshold is `health.schema_drift_runs` (default 3). State is keyed by target name and source
name, so multiple targets and environments do not share observations.

The state file is local by default (`build/health/state.json`). To persist it between CI runs,
store it as an artifact or cache — the daily workflow uses `actions/cache` with key prefix
`detops-health-state-`. Do not commit the state file.

## Enabling live health in GitHub Actions

The daily workflow has an optional `live-health` job. It runs only when the repository variable
`DETOPS_LIVE_HEALTH_ENABLED` is `true`. It needs the compiled build artifact from the gate job,
so the gate must succeed first.

Create a GitHub environment named `detection-health` (recommended: separate from
`detection-production`) and add:

| Type | Name | Purpose |
|---|---|---|
| Secret | `SPLUNK_URL` | Splunk management URL for health probes |
| Secret | `SPLUNK_TOKEN` | Splunk token with search access |
| Secret | `ELASTIC_URL` | Elasticsearch URL for health probes |
| Secret | `ELASTIC_API_KEY` | Elasticsearch API key (if security is enabled) |
| Variable | `DETOPS_LIVE_HEALTH_ENABLED` | `true` to enable the job (repository variable) |
| Variable | `DETOPS_LIVE_HEALTH_TARGETS` | Space-separated targets, default `splunk` (e.g. `splunk elastic`) |
| Variable | `SPLUNK_INSECURE` / `ELASTIC_INSECURE` | `true` only for lab certificates |

Use least-privilege read/search credentials for health, separate from deployment credentials.
The health job never deploys anything.

The job restores `actions/cache` state, runs `detops health --live --state .detops-health/state.json`,
appends the Markdown to the job summary, uploads the report, and updates an open issue labelled
`detection-health-failure` if it fails.

## Live validation of the rule queries themselves

Health answers "is the data/schema/volume healthy?" It does not answer "does the compiled query
fire on the fixture events?". The example harness in
[`examples/live-validation/run_splunk.py`](../examples/live-validation/run_splunk.py) does that
against a disposable Splunk:

```bash
# Splunk management API + HEC environment, e.g. for a local container:
export SPLUNK_URL="https://127.0.0.1:18089"
export SPLUNK_TOKEN="..."       # or SPLUNK_USERNAME / SPLUNK_PASSWORD
export SPLUNK_HEC_URL="https://127.0.0.1:18088"
export SPLUNK_HEC_TOKEN="..."
export SPLUNK_INSECURE=true

detops compile
python examples/live-validation/run_splunk.py --create-index
```

The harness translates fixture events with the Splunk field-mapping pipeline, sends them over
HEC, waits for indexing, executes each compiled Splunk query against only that rule's fixture
events, and checks the positive/negative expectations. See
[`examples/live-validation/README.md`](../examples/live-validation/README.md) for the disposable
container commands. The same flow is automated weekly in the
[`detection-live-splunk` workflow](../.github/workflows/detection-live-splunk.yml), with generated
per-run credentials, no repository secrets, and a disposable Splunk container on the runner.

On 2026-12-14 the starter was verified against a disposable Splunk 10.6.2.5 container on
localhost:

- all 8 compiled Splunk queries passed with 27/27 fixture events indexed;
- live health on the same data completed with 46 checks: 40 passed and 6 were informational
  (disabled target and first-run volume baselines);
- `detops deploy splunk` created 8 saved searches, a second run updated all 8 and created none;
- a real bug in the update path (sending `name` on the item endpoint caused HTTP 409) was found
  and fixed.

The [`detection-live-splunk` workflow](../.github/workflows/detection-live-splunk.yml) repeated
the same validation on a GitHub-hosted runner on 2026-12-14 (run
[49393636064](https://github.com/idanbuller/DetectionEngineering/actions/runs/49393636064)):
27/27 fixture events indexed, 8/8 compiled Splunk queries passed, 46 health checks reported
40 pass and 6 informational results, and deployment created 8 saved searches then updated 8 and
created none on the second run. It uses generated per-run credentials and no repository secrets.

Elastic health and Elastic rule import are also exercised against a disposable
Elasticsearch/Kibana stack by the
[`detection-live-elastic` workflow](../.github/workflows/detection-live-elastic.yml). On
2026-12-16 the local and [GitHub](https://github.com/idanbuller/DetectionEngineering/actions/runs/49863458077)
runs indexed 24 fixture events, passed 7/7 compiled EQL rules, reported 39 live health checks with
no failures (34 pass and 5 informational on the first run), and imported 7 rules on the first pass
then updated 7 on the second. The Wazuh and Sentinel labs validate rule
execution and artifacts; they do not yet have `detops health --live` adapters.

## Limitations and next checks

- The live probes cover Splunk and Elasticsearch only. Wazuh, Sentinel and Microsoft Defender
  have no health adapters yet; their live labs validate compiled rules and artifacts instead.
- Schema drift only checks target fields required by the source contract. It does not detect new
  or removed optional fields, value-distribution shifts, or host-set drift.
- `index_health` is implemented for Elastic index-not-found; Splunk index absence currently
  surfaces as `log_coverage`.
- State is local/CI-cache based unless you supply a shared state store; concurrent runs can race
  on the same state file. Run one live health job per environment.
- Catalogued checks remain next steps. The most valuable additions are `dead_silence`,
  `scheduler_skips`, `field_value_drift`, `host_drift`, `lookup_match_rate`, and Splunk
  data-model/macro checks.

# Targets and compilation

A **target** is one destination query language or product. Targets are declared in
[`detops.yml`](../detops.yml); each target points at an installed pySigma backend, a list of
processing pipelines, and an artifact format.

The starter ships five targets:

| Target | Backend | Pipelines | Native artifact | Native deploy adapter |
|---|---|---|---|---|
| `splunk` | `splunk` | `splunk_windows`, local CIM mapping, local index overlay | `savedsearches.conf` | Yes (`detops deploy splunk`) |
| `elastic` | `eql` | `ecs_windows`, local Unix ECS mapping | Kibana detection-rule NDJSON | Yes (`detops deploy elastic`) |
| `wazuh` | native Wazuh 4.x XML compiler | none (reviewed field map in code) | `detops_rules.xml` | Yes (`detops deploy wazuh`) |
| `sentinel` | `kusto` | `microsoft_xdr` | Sentinel scheduled-rule ARM template | No; deploy the ARM template with your approved Azure pipeline |
| `microsoft_defender` | `kusto` | `microsoft_xdr` | Per-rule KQL query files | No; publish the query files and import/deploy with your approved Microsoft process |

The compiled query list is also stored in `build/compile/manifest.json` for every target.

## Why these targets look different

- Splunk's `splunk_windows` pipeline adds Windows log-source conditions. A local pipeline maps
  fields to this starter's CIM-ish names and adds `index=security`, a placeholder that must be
  changed for a real environment.
- Elastic's `ecs_windows` pipeline handles Windows fields. The local Unix pipeline adds ECS
  mappings for Linux and macOS process events. Elastic Security expects EQL rules as NDJSON for
  import.
- Microsoft Defender XDR uses the Kusto backend's `microsoft_xdr` pipeline. No mapping exists in
  the starter for AWS CloudTrail, so the AWS rule is explicitly excluded for this target.
- Wazuh 4.x rules are flat conjunctions, so a direct Sigma translation is usually wrong. `detops`
  expands the rule to field-level disjunctive normal form and emits one sibling Wazuh rule per
  branch; negated conditions become `<field negate="yes">`. There is no official pySigma Wazuh
  backend, so the target uses a small native compiler that refuses fields or modifiers it cannot
  map faithfully. Wazuh 5's Sigma-YAML detection engine is a different format and is not emitted
  by this target.
- Microsoft Sentinel uses the same `microsoft_xdr` KQL for the reviewed Microsoft tables and then
  wraps each query in a scheduled `Microsoft.SecurityInsights/alertRules` ARM resource. This keeps
  the KQL, tactics, techniques, severity and query cadence in one deployable artifact.

The Microsoft Kusto plugin currently requires an older pySigma, which affects both `sentinel` and
`microsoft_defender`. See [Compatibility environment](#compatibility-environment).

## Configuration reference

```yaml
version: 1
rules_dir: rules
tests_dir: tests
build_dir: build

policy:
  require_tests: true
  require_negative_tests: true
  require_mitre_technique: true
  require_references: true
  require_false_positives: true
  min_description_length: 20
  max_title_length: 120
  allowed_statuses: [stable, test, experimental, deprecated, unsupported]
  allowed_levels: [informational, low, medium, high, critical]

targets:
  elastic:
    backend: eql
    pipelines:
      - ecs_windows
      - pipelines/elastic/field_mappings.yml
    artifact: elastic_siem_ndjson
    index_patterns:
      - winlogbeat-*
      - logs-*
    interval: 5m
    lookback: 6m
    max_signals: 100
    enabled: false
    exclude:
      - rule: cloud/aws/*
        reason: No reviewed ECS mapping for AWS CloudTrail yet.
```

### Top-level keys

| Key | Meaning |
|---|---|
| `version` | Must be `1`. |
| `rules_dir` | Directory scanned for `*.yml` / `*.yaml` rules. Relative to `detops.yml`. |
| `tests_dir` | Directory scanned for `*.test.yml` / `*.test.yaml`. |
| `build_dir` | Generated output directory. Defaults to `build`. It is wiped by CI, not committed. |
| `policy` | Validation switches and limits. See the reference above and [`detops/src/detops/config.py`](../detops/src/detops/config.py). |
| `targets` | Mapping of target name to target definition. Names are used on the CLI and in artifact paths. |

Unknown keys are errors. This catches typos before they silently disable a check.

### Policy keys

| Key | Default | Effect |
|---|---|---|
| `require_tests` | `true` | Every rule must have a `*.test.yml` that references it. |
| `require_negative_tests` | `true` | Each tested rule needs at least one `expect: no_match` case. |
| `require_mitre_technique` | `true` | At least one tag must look like `attack.tXXXX` or `attack.tXXXX.YYY`. |
| `require_references` | `true` | `references` must be a non-empty list. |
| `require_false_positives` | `true` | `falsepositives` must be a non-empty list. |
| `min_description_length` | `20` | Minimum description length. |
| `max_title_length` | `120` | Maximum title length. |
| `allowed_statuses` | stable, test, experimental, deprecated, unsupported | Lifecycle values accepted in `status`. |
| `allowed_levels` | informational, low, medium, high, critical | Severity values accepted in `level`. |

### Target keys

| Key | Required | Meaning |
|---|---|---|
| `backend` | yes | Backend identifier passed to `sigma convert -t`, e.g. `splunk`, `eql`, `kusto`, `lucene`, `esql`. `wazuh` selects the native Wazuh compiler instead. |
| `pipelines` | no | Built-in pipeline names or relative paths to pipeline YAML files. Passed as repeated `-p` flags. Ignored by the native Wazuh compiler. |
| `format` | no | `sigma convert -f` format; default `default`. Used when a custom `query_files` artifact wants a backend-native format. |
| `artifact` | no | `splunk_savedsearches`, `elastic_siem_ndjson`, `wazuh_rules_xml`, `sentinel_analytics_rules`, or `query_files` (default). |
| `sigma_bin_env` | no | Name of an environment variable holding the Sigma executable for this target. Used for the compatibility environment. |
| `exclude` | no | Rules intentionally not compiled for this target. Entries are a glob string or `{rule: <glob>, reason: <text>}`. |
| `index_patterns` | for Elastic | Index patterns written into Elastic detection rules. |
| `interval` | no | Elastic rule schedule interval and Sentinel `queryFrequency` source, default `5m`. |
| `lookback` | no | Elastic rule lookback (rendered as `now-6m`) and Sentinel `queryPeriod` source, default `6m`. |
| `max_signals` | no | Elastic `max_signals`, default `100`. |
| `enabled` | no | Whether rules/artifacts are active after deployment. Defaults to `false` for safety. |
| `schedule` | no | `cron`, `earliest`, `latest` strings. Used by the Splunk saved-search artifact and adapters. |

Artifact/backend combinations are checked: `splunk_savedsearches` requires `backend: splunk`,
`elastic_siem_ndjson` requires `backend: eql`, `wazuh_rules_xml` requires `backend: wazuh`, and
`sentinel_analytics_rules` requires `backend: kusto`. Other backends can still use `query_files`;
if that backend requires a pipeline, pass one in `pipelines`.

### Pipeline paths and priorities

Built-in names (`splunk_windows`, `ecs_windows`, `microsoft_xdr`, ...) come from installed
Sigma plugins. Local YAML files are resolved relative to the repository root. Pipelines are
applied in `priority` order, not list order: the built-ins use priority 20; the local field maps
use 50; the Splunk index overlay uses 100. Keep those priorities when you add transformations
that must run after field-name mapping.

### Exclusions and drift

An exclusion is a reviewed, target-specific decision, not a place to hide compile errors. Each
one appears in the per-target manifest and in `build/coverage/coverage.md`. If you remove an
exclusion or add a rule that exercises a missing mapping, CI fails at compile time instead of
silently emitting a query for a field your data does not have.

## Current target pipelines

### Splunk

`pipelines/splunk/field_mappings.yml` maps:

| Sigma | Local |
|---|---|
| `Image` | `process` |
| `ParentImage` | `parent_process` |
| `OriginalFileName` | `process_name` |
| `CommandLine` | `cmdline` |
| `ParentCommandLine` | `parent_cmdline` |
| `User` | `user` |
| `TargetObject` | `registry_path` |
| `Details` | `registry_value` |
| `QueryName` | `query` |

`pipelines/splunk/env.yml` adds `index=security`. Replace it with the index(es) you actually
receive, or split it by log source. The AWS rule uses CloudTrail field names and is not remapped.

Test a change:

```bash
detops compile --target splunk
detops coverage
```

### Elastic

The target compiles to EQL because Elastic Security detection rules accept EQL. The built-in
`ecs_windows` pipeline maps Windows fields. The local Unix pipeline maps `Image`,
`ParentImage`, `CommandLine`, `ParentCommandLine` and `User` to ECS for Linux and macOS process
creation events. `index_patterns` is a starter list and should be narrowed to the indices that
actually hold the data (for example, `logs-windows.sysmon_operational-*`).

The generated NDJSON intentionally has an empty `threat` array and does not fabricate ATT&CK
framework mappings. The rules retain ATT&CK tags. Add a reviewed framework mapping if your
Elastic process requires it; `detops` coverage is generated independently from Sigma tags.

The Elastic AWS CloudTrail rule is excluded until a reviewed ECS mapping and target test exist.

### Wazuh 4.x

The `wazuh` target emits native Wazuh manager XML at
`build/compile/wazuh/detops_rules.xml`, plus one `.xml` fragment per Sigma rule. The compiler
uses reviewed field mappings for Windows/Sysmon process and registry telemetry and for AWS
CloudTrail events delivered by the Wazuh AWS module. Windows rules are field-scoped rather than
chained to parent rules: they require the Sysmon provider plus event ID 1 or 13, which keeps the
same content usable with Wazuh's EventChannel decoder in production and generic-JSON `logtest`
fixtures in the lab. AWS rules additionally use `if_group: amazon`, the Wazuh AWS module's parent
group, plus `integration=aws` and `aws.source=cloudtrail`.

A Wazuh rule is a flat conjunction. The compiler:

- expands field-level ORs into disjunctive normal form and emits one sibling rule per branch;
- keeps multiple values on one field as one PCRE2 alternation;
- emits `|contains|all` values as separate ANDed fields;
- converts negated Sigma selections into `<field negate="yes">`, not comments;
- assigns deterministic rule IDs starting at `100100` (review collisions with other local rules);
- refuses a rule if it needs an unmapped field, modifier or logsource.

The starter excludes the Linux rule because Wazuh's auditd decoder has no single `CommandLine`
field, and the macOS rule because the osquery process decoder has no parent executable path. The
AWS and Windows/Sysmon rules compile. Wazuh 5's newer Sigma-YAML detection engine is not the same
artifact format; this target is specifically for Wazuh 4.x managers.

Native deployment uses:

```bash
export WAZUH_URL=https://wazuh.example.com:55000
export WAZUH_USERNAME=wazuh
export WAZUH_PASSWORD='...'
detops deploy wazuh --dry-run
detops deploy wazuh
```

The adapter authenticates, uploads `detops_rules.xml` with `overwrite=true` through
`/rules/files/{filename}`, then requests `/manager/restart`. Secret handling is described in
[Deploying](deploying.md). The self-contained lab uses the same manager API for upload/restart
and validates the field-scoped rules through `logtest`.

### Microsoft Sentinel

The `sentinel` target compiles the same reviewed Microsoft KQL as `microsoft_defender` (the
`microsoft_xdr` pipeline) and then renders each query as a scheduled
`Microsoft.SecurityInsights/alertRules` resource. The artifact is
`build/compile/sentinel/analytics-rules.arm.json`.

The starter uses `DeviceProcessEvents` and `DeviceRegistryEvents`, the tables produced by
Defender XDR connectors into Microsoft Sentinel. No reviewed `AWSCloudTrail` mapping exists yet,
so the AWS rule is excluded. Sigma tactics and techniques become Sentinel `tactics` and
`techniques`, Sigma severity becomes Sentinel severity, and `interval`/`lookback` become ISO-8601
`queryFrequency`/`queryPeriod`. Rules are emitted with `enabled: false` unless the target is
enabled.

Deploy from the generated ARM template with your approved Azure path, for example:

```bash
az deployment group create \
  --resource-group <resource-group> \
  --template-file build/compile/sentinel/analytics-rules.arm.json \
  --parameters workspaceName=<log-analytics-workspace>
```

The live Sentinel lab does not need an Azure subscription: it starts the Azure Data Explorer
Kusto emulator, creates `DeviceProcessEvents`/`DeviceRegistryEvents`, loads the mapped fixtures,
runs every compiled KQL query and validates the ARM template shape. This proves query-level
behavior and the artifact contract, not Azure control-plane deployment or connector-specific
ingestion.

### Microsoft Defender XDR

The target compiles to `microsoft_xdr` KQL and writes one `.kql` file per rule under
`build/compile/microsoft_defender/queries/`. `detops` 0.1 does not implement a native deployment
adapter for Microsoft because Defender custom detections are not deployed through the same API
as Splunk or Kibana. Use the generated KQL and manifest with your approved pipeline (for example
Defender custom detections, Sentinel analytics rules, or a Microsoft Graph integration), and add
an adapter here if you automate it.

The `microsoft_xdr` pipeline has no AWS CloudTrail table mapping, so the AWS rule is excluded.

## Compatibility environment

The Kusto plugin's published version compatible with sigma-cli 4.x/pySigma 2.x does not exist at
the time of writing (checked 2026-12-14). The repository therefore pins:

- primary environment: `sigma-cli 4.2.0`, `pySigma 2.4.0`, Splunk backend 3.2.0, Elasticsearch
  backend 2.2.1 — see [`requirements/sigma-targets.txt`](../requirements/sigma-targets.txt);
- Microsoft compatibility environment: `sigma-cli 3.1.0`, Kusto backend 1.0.1 — see
  [`requirements/sigma-microsoft-xdr.txt`](../requirements/sigma-microsoft-xdr.txt).

Install the compatibility environment separately:

```bash
python -m venv .venv-microsoft
.venv-microsoft/bin/python -m pip install -r requirements/sigma-microsoft-xdr.txt
export DETOPS_SIGMA_MICROSOFT="$PWD/.venv-microsoft/bin/sigma"
detops doctor
```

On Windows use the `.venv-microsoft\Scripts\python.exe` and `sigma.exe` paths. CI does this in
the composite action [`.github/actions/setup-detops`](../.github/actions/setup-detops/action.yml).

The compatibility environment is used only for **conversion**. Fixture tests use `sigma match`
from the primary environment. Do not merge the two requirement files; expect to delete the
compatibility job once the plugin catches up.

## Adding a target

1. Install the pySigma backend/pipeline package into the primary environment (for example
   `pip install pySigma-backend-loki`). Confirm `sigma list targets` and `sigma list pipelines`.
2. Add a target in `detops.yml` with `backend` and whichever built-in or local pipelines it
   requires. Use `artifact: query_files` unless you implement an artifact renderer and adapter.
3. Run `detops doctor --target <name>` and `detops compile --target <name>`.
4. If some rules cannot be translated due to missing mappings, add a reviewed `exclude` entry or
   write the pipeline. Do not disable the target globally.
5. Add the target to CI. For a query-file target, upload the generated query files and manifest;
   for a new deployment adapter, add unit tests with mocked HTTP and a clearly documented
   environment variable contract (see [`deploying.md`](deploying.md)).

The fixture tests do not need to change: they test Sigma logic in the rule's native schema and
are independent of targets.

## Checking generated queries

Compiled output is in `build/compile/<target>/`. For quick review:

```bash
detops compile --target splunk
detops compile --target elastic
detops coverage
```

For the older Splunk linting workflow, `spl-lint` lints converted SPL. `detops` itself does not
duplicate `spl-lint`; the detection gate runs it on the generated queries:

```bash
detops compile --target splunk
spl-lint --no-config --fail-on warning build/compile/splunk/queries
```

The starter's Splunk queries use `index="security"` and local field names. The eight-rule starter
currently produces only info-level leading-wildcard findings, so the warning gate passes; run
`spl-lint` after any environment pipeline change and treat new warnings as review items. Install
the local linter with `python -m pip install -e ./spl-lint`.

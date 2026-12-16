# Live validation labs

Fixture tests prove Sigma logic. These labs prove the compiled queries, health contracts and
deployment artifacts against real engines, without requiring persistent vendor tenants:

| Lab | Real engine | Harness | GitHub workflow |
|---|---|---|---|
| Splunk | Splunk Enterprise (HEC + management API) | [`run_splunk.py`](run_splunk.py) | [`detection-live-splunk.yml`](../../.github/workflows/detection-live-splunk.yml) |
| Elastic/Kibana | Elasticsearch + Kibana 8.19 | [`run_elastic.py`](run_elastic.py) | [`detection-live-elastic.yml`](../../.github/workflows/detection-live-elastic.yml) |
| Wazuh | Wazuh manager 4.14 + `logtest` API | [`run_wazuh.py`](run_wazuh.py) | [`detection-live-wazuh.yml`](../../.github/workflows/detection-live-wazuh.yml) |
| Azure Sentinel | Microsoft Kusto emulator | [`run_sentinel.py`](run_sentinel.py) | [`detection-live-sentinel.yml`](../../.github/workflows/detection-live-sentinel.yml) |

Each workflow starts a disposable engine with generated credentials, compiles the relevant target,
runs the harness, uploads logs/artifacts and removes its own container. They are scheduled weekly
and can be run on demand. No repository secrets are required.

## Splunk

The Splunk lab sends fixture events over HEC, runs every compiled Splunk query, runs live health
checks and exercises create/update deployment of saved searches. It is a local/disposable-lab
example; it creates an index and does not touch other Splunk instances.

Start a disposable Splunk (Docker assumed):

```bash
docker run -d --name detops-splunk-live \
  -p 127.0.0.1:18001:8000 \
  -p 127.0.0.1:18089:8089 \
  -p 127.0.0.1:18088:8088 \
  -e SPLUNK_START_ARGS=--accept-license \
  -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  -e SPLUNK_ROLE=splunk_standalone \
  -e SPLUNK_PASSWORD='choose-a-strong-password' \
  splunk/splunk:latest
```

Wait until the container is healthy (about 80 seconds on first start here). The image creates an
admin account and an enabled HEC input named `splunk_hec_token`; HEC is HTTPS on port 8088. The
harness can discover the active HEC token through the management API using admin credentials.
Create a management API token if you want to exercise the same token path used by CI:

```bash
curl -k -u admin:'choose-a-strong-password' \
  -X POST 'https://127.0.0.1:18089/services/authorization/tokens?output_mode=json' \
  -d name=admin -d audience=detops-live-validation
```

The token is `entry[0].content.token`. Install `detops` and compile:

```bash
python -m pip install -e ./detops
detops compile
```

Set the environment (use a token **or** username/password):

```bash
export SPLUNK_URL="https://127.0.0.1:18089"
export SPLUNK_TOKEN="<management-api-token>"       # or SPLUNK_USERNAME=admin + SPLUNK_PASSWORD=...
export SPLUNK_HEC_URL="https://127.0.0.1:18088"
export SPLUNK_INSECURE=true
python examples/live-validation/run_splunk.py --create-index --timeout 180
```

For health and deployment against the same instance:

```bash
detops health --live --target splunk
export SPLUNK_APP=search
export SPLUNK_OWNER=nobody
detops deploy splunk --dry-run
detops deploy splunk
detops deploy splunk        # second run should update all and create none
```

The starter target has `enabled: false`, so deployed saved searches are created disabled. Set
`enabled: true` in `detops.yml` only after you have reviewed them in the lab.

Recorded results: on 2026-12-14, 8/8 compiled queries passed with 27/27 fixture events indexed;
live health reported 46 checks (40 pass, 0 fail, 6 informational); deployment created 8 saved
searches and then updated 8. The first run also exposed an HTTP 409 update bug, fixed and covered
by a unit test. The GitHub run on that date repeated the result (run
[49393636064](https://github.com/idanbuller/DetectionEngineering/actions/runs/49393636064)).

## Elastic/Kibana

The Elastic lab runs Elasticsearch and Kibana 8.19 with security enabled, maps fixture events to
ECS, validates compiled EQL through `_eql/search`, runs live health checks and imports the rules
through Kibana's detection engine API. The canonical local setup is the `docker run` sequence in
the [Elastic workflow](../../.github/workflows/detection-live-elastic.yml); this harness is the
part that validates and reports.

The setup helper creates the `kibana_system` password and an API key used by both Elasticsearch
and Kibana:

```bash
export ELASTIC_URL=http://127.0.0.1:19200
export ELASTIC_PASSWORD='...'      # set on the disposable Elasticsearch container
python examples/live-validation/prepare_elastic_lab.py
```

It prints one JSON object containing `kibana_system_password` and `api_key`. Start Kibana with
that password, then use the API key as `ELASTIC_API_KEY` and `KIBANA_API_KEY`:

```bash
export KIBANA_URL=http://127.0.0.1:15601
python examples/live-validation/run_elastic.py
detops health --live --target elastic
detops deploy elastic --dry-run
detops deploy elastic
detops deploy elastic      # second run should report 7 updated and 0 created
```

`run_elastic.py` creates per-rule indices for EQL validation and also creates the `logs-*` data
streams that `health/sources.yml` expects. The first import creates seven rules; the second import
updates them. The harness targets a disposable cluster: it installs high-priority data-stream
templates for those lab `logs-*` namespaces so the fixtures exercise the same wildcard patterns
as the target configuration. Do not run it against a cluster whose `logs-*` templates you need to
preserve unchanged.

Recorded result on 2026-12-16: 24 query fixtures and 24 health fixtures were loaded; **7/7** EQL
rules passed; live health reported **39 checks, 34 pass, 0 fail and 5 informational** on the first
run (the informational results were the disabled target and first-run volume baselines); the first
Kibana import created **7** rules and the second updated **7**, with **0** failed. The GitHub live
run [49863458077](https://github.com/idanbuller/DetectionEngineering/actions/runs/49863458077)
repeated exactly those results.

## Wazuh

The Wazuh lab runs a Wazuh 4.14 manager, uploads the generated XML through the manager API,
restarts the manager, and validates every compiled rule with the manager's `logtest` API. Windows
rules are field-scoped: they require the Sysmon provider plus event ID 1 or 13. AWS rules use the
built-in `amazon` group plus `integration=aws` and `aws.source=cloudtrail`. That lets the lab
feed generic JSON fixtures through `logtest` without modifying any built-in Wazuh ruleset file.

Start the manager:

```bash
docker run -d --name detops-wazuh-live \
  -p 127.0.0.1:15500:55000 \
  -e API_USERNAME=wazuh \
  -e API_PASSWORD='choose-a-strong-password' \
  wazuh/wazuh-manager:4.14.11
```

Wait for `/security/user/authenticate` to return 200, then deploy and validate:

```bash
export WAZUH_URL=https://127.0.0.1:15500
export WAZUH_USERNAME=wazuh
export WAZUH_PASSWORD='choose-a-strong-password'
export WAZUH_INSECURE=true
detops compile --target wazuh
detops deploy wazuh --dry-run
detops deploy wazuh
python examples/live-validation/run_wazuh.py --timeout 180
```

`detops deploy wazuh` uploads `detops_rules.xml` with overwrite and requests a manager restart.
The harness validates each positive and negative fixture case; it includes AWS/CloudTrail fixtures
wrapped for the Wazuh AWS module and Windows/Sysmon fixtures with the fields the compiled rules
use. Linux and macOS are excluded from this target for the reasons in `detops.yml`.

Recorded result on 2026-12-16: Wazuh 4.14.11 accepted the upload and restart, the second overwrite
also succeeded, and **6/6** compiled rules passed all **20** fixture events. The GitHub live run
[49868487039](https://github.com/idanbuller/DetectionEngineering/actions/runs/49868487039) passed
the same 6 rules after both manager restarts.

## Azure Sentinel

The Sentinel lab compiles the `sentinel` target with the compatibility-pinned Kusto backend,
starts the Azure Data Explorer Kusto emulator, loads fixtures into `DeviceProcessEvents` and
`DeviceRegistryEvents`, runs every compiled KQL query, and checks the generated ARM template has
one scheduled analytics-rule resource per compiled rule.

Start the emulator:

```bash
docker run -d --name detops-kusto-live \
  -m 4G -p 127.0.0.1:18080:8080 -e ACCEPT_EULA=Y \
  mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
```

Then compile and validate:

```bash
export DETOPS_SIGMA_MICROSOFT="$PWD/.venv-microsoft/bin/sigma"
export KUSTO_URL=http://127.0.0.1:18080
detops compile --target sentinel
python examples/live-validation/run_sentinel.py --timeout 300
```

The emulator does not provide Microsoft Sentinel's control plane or connectors. It proves the
Kusto query logic against the reviewed Microsoft tables and validates the ARM template contract;
it is the no-Azure-subscription path used by CI. The ARM template is written to
`build/compile/sentinel/analytics-rules.arm.json` and can be deployed with
`az deployment group create` when an Azure workspace is available.

Recorded result on 2026-12-16: **7/7** compiled KQL rules passed against **24** fixture events and
the ARM template contained **7** scheduled rule resources. The GitHub live run
[49863468785](https://github.com/idanbuller/DetectionEngineering/actions/runs/49863468785)
repeated the result. The AWS rule is excluded from this target pending a reviewed CloudTrail
mapping.

## What the harnesses do

- They load the canonical Sigma rules, fixtures, health sources and the compiled manifest.
- They translate fixture fields into the names used by each target and keep a per-case test ID.
- They execute the compiled query (or logtest event) and compare every `match` / `no_match`
  expectation with the IDs that actually fired.
- They exit non-zero and print the failed case and count when an expectation is missed.

The compiled artifacts are not edited by hand. Fix the Sigma rule, pipeline or target mapping and
recompile.

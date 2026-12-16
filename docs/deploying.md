# Deploying compiled detections

`detops` deploys from the compiled manifest, not by re-running conversion. For a safe rollout:

```bash
detops compile                       # or detops build
cat build/compile/manifest.json      # inspect target counts and rule queries
detops deploy splunk --dry-run       # show the planned saved-search upserts
detops deploy wazuh --dry-run        # show the planned Wazuh rules upload
```

The public repository does not include persistent vendor credentials. Adapter unit tests use
mocked HTTP, while the self-contained weekly labs exercise the Splunk, Elastic/Kibana and Wazuh
adapters against real disposable instances. Exercise the commands against non-production vendor
instances before using them in production; a lab pass is not a substitute for reviewing your own
field mappings and schedules.

## Splunk

### Prerequisites

1. A Splunk app to own the detection objects (for example `detection_engineering`). Detection
   objects can be global or app-scoped; the adapter creates them under the namespace you specify.
2. An authentication token for a user that can read and write saved searches in that app. Prefer
   a dedicated service account over an administrator's personal token.
3. Network access from the CI runner (or your workstation) to the management port, usually 8089.
4. A trusted TLS certificate. `SPLUNK_INSECURE=true` exists for a lab with a self-signed
   certificate and should not be the production setting.

### Environment contract

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `SPLUNK_URL` | yes | — | Management URL, e.g. `https://splunk.example.com:8089` |
| `SPLUNK_TOKEN` | yes | — | Token sent as `Authorization: Bearer <token>` (preferred) |
| `SPLUNK_USERNAME` / `SPLUNK_PASSWORD` | no | — | Basic-auth fallback for a disposable/local lab when no token is set |
| `SPLUNK_APP` | no | `search` | App namespace in `/servicesNS/{owner}/{app}` |
| `SPLUNK_OWNER` | no | `nobody` | Owner namespace; `nobody` means app/shared context |
| `SPLUNK_INSECURE` | no | unset | `1`, `true`, `yes` or `on` disables TLS verification |

Example for PowerShell:

```powershell
$env:SPLUNK_URL = "https://splunk-lab.example.com:8089"
$env:SPLUNK_TOKEN = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText
$env:SPLUNK_APP = "detection_engineering"
detops deploy splunk --dry-run
detops deploy splunk
```

### What the adapter does

For each compiled rule in `build/compile/manifest.json`:

- Name: `detops_<sigma-uuid>`.
- Lookup: `GET /servicesNS/{owner}/{app}/saved/searches/<name>`.
- If missing: `POST /servicesNS/{owner}/{app}/saved/searches` with `name` and search settings.
- If present: `POST /servicesNS/{owner}/{app}/saved/searches/<name>` to update it.
- Payload includes `search`, `description`, `disabled`, `is_scheduled`, `cron_schedule`,
  `dispatch.earliest_time` and `dispatch.latest_time`, derived from the target definition in
  `detops.yml` and the generated manifest.

`disabled` is `1` when `enabled: false` (the default) and `0` when `enabled: true`. The search
stays schedulable in Splunk, but does not run until enabled. After validation, set
`enabled: true` for the target, rebuild, and redeploy. Review the schedule settings
(`schedule.cron`, `schedule.earliest`, `schedule.latest`) for your environment. The starter uses
every five minutes with a ten-minute lookback.

The UUID is the object identity. Editing a rule title, description or query updates the same
saved search. Changing the Sigma `id` creates a new saved search and leaves the old one behind.

### What it does not do

- It does not delete saved searches that disappeared from the manifest. Remove or disable them
  explicitly. Automatic deletion of detection objects is intentionally left out of the starter.
- It does not enable alert actions, email notifications, lookup updates, macros or teams.
- It does not run a search after deployment. Use the vendor UI, a scheduled smoke test, or a live
  validation runner for that.
- It does not manage Splunk apps, indexes or lookups.

To roll back, disable the saved search in Splunk for immediate containment, then revert the
detection change on `main` and redeploy. The old saved search will be updated to match the
reverted bundle if the rule still exists; otherwise remove it manually.

## Elastic Security

### Prerequisites

1. A Kibana instance reachable by the runner.
2. A Kibana API key with permission to read and write detection rules (Security → Rules and
   Alerts management). Use a dedicated key for CI.
3. A non-production space for the first rollout. Set `KIBANA_SPACE` to use a space; the adapter
   prefixes the URL with `/s/<space>`.
4. A reviewed `index_patterns` list and data view mapping in `detops.yml`. The starter's broad
   list is not a production recommendation.

### Environment contract

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `KIBANA_URL` | yes | — | Kibana base URL |
| `KIBANA_API_KEY` | yes | — | Sent as `Authorization: ApiKey <key>` |
| `KIBANA_SPACE` | no | none | Space ID; URL becomes `{KIBANA_URL}/s/{space}` |
| `KIBANA_INSECURE` | no | unset | Disables TLS verification for a lab |

### What the adapter does

The target's `detection-rules.ndjson` artifact is uploaded to:

```text
POST {KIBANA_URL}[/s/{space}]/api/detection_engine/rules/_import?overwrite=true
Content-Type: multipart/form-data
kbn-xsrf: true
```

Each line has a stable `rule_id` (the Sigma UUID), EQL `query`, `language: eql`, schedule
settings, tags, author/reference/false-positive metadata, and the configured severity and risk
score. `enabled` follows the target's `enabled` setting (default `false`). Import uses
`overwrite=true`, so repeated deployments update rules with the same `rule_id`.

The generated rule uses an empty `threat` array. It does not claim MITRE framework mappings that
were not explicitly reviewed. ATT&CK tags from the Sigma rule remain on the rule. If your
process requires Elastic `threat` objects, add a target-specific step after import or extend the
renderer with a reviewed mapping.

### What it does not do

- It does not delete rules absent from the bundle.
- It does not create/update index patterns, data views, exception lists, actions/connectors or
  exception items.
- It does not verify that the EQL rule returns alerts on real data. Import acceptance and alert
  correctness are different things.
- It does not map Sigma tags to Elastic ATT&CK framework objects automatically.

Elastic rule behavior depends on field mappings, the EQL dialect of your version, index patterns
and timing. Before enabling a rule:

1. run the query against the intended data in Discover or the rule preview;
2. validate the negative fixture logic against real benign activity;
3. set `enabled: true` only after reviewing results.

Rollback follows the same pattern as Splunk: disable in Kibana first, revert the rule in Git, and
redeploy. Rules no longer present in the manifest remain in Kibana until removed or disabled
there.

## Wazuh 4.x

### Prerequisites

1. A Wazuh 4.x manager API reachable from the runner (default port 55000) and an API user with
   permission to upload rules and restart the manager. The default `wazuh` user or a dedicated
   service account with the same permissions works for the starter.
2. A backup of `/var/ossec/etc/rules/` and a review of rule IDs. The compiler starts at `100100`,
   which must not collide with other local rules.
3. A trusted TLS certificate. `WAZUH_INSECURE=true` is for a disposable lab only.
4. A Wazuh version supported by this target: 4.x XML rules. Wazuh 5's Sigma-compatible YAML
   detection engine is not this artifact format.

### Environment contract

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `WAZUH_URL` | yes | — | Manager API base URL, e.g. `https://wazuh.example.com:55000` |
| `WAZUH_USERNAME` | yes | — | Wazuh API user |
| `WAZUH_PASSWORD` | yes | — | Wazuh API password |
| `WAZUH_INSECURE` | no | unset | Disables TLS verification for a lab |

### What the adapter does

1. Authenticates with `GET /security/user/authenticate` and obtains a JWT.
2. Uploads the combined XML as `detops_rules.xml` with `overwrite=true` through
   `PUT /rules/files/detops_rules.xml`.
3. Requests `PUT /manager/restart` so the manager loads the updated rule set.
4. Reports how many compiled rules were in the uploaded file.

The upload overwrites only `detops_rules.xml`; it does not edit built-in rules or other local
rule files. Rule IDs are deterministic within a compile, but inserting or reordering rules can
change branch IDs. Review the diff and the IDs generated for your environment.

### What it does not do

- It does not delete other custom rules or files, nor prune rules removed from a prior bundle.
- It does not perform a production logtest. The live lab uses `logtest` with a disposable
  manager and generic JSON fixtures; production Windows rules remain field-scoped, while AWS
  rules use the Wazuh AWS module's `amazon` group.
- It does not configure Wazuh agent groups, decoders, active responses, indexer outputs or
  dashboards. Only the rule file is managed.
- It does not cover Wazuh 5 native Sigma YAML rules.

To roll back, restore the previous `detops_rules.xml` (or remove it through the Wazuh manager)
and restart the manager again. If a rule ID changed, the old ID disappears only when its file is
removed or overwritten.

## Microsoft Sentinel

There is no native deployment adapter in `detops` 0.1. `detops compile --target sentinel` writes
`build/compile/sentinel/analytics-rules.arm.json`, plus per-rule KQL query files and a manifest.
The ARM template creates scheduled `Microsoft.SecurityInsights/alertRules` resources and expects
one parameter, `workspaceName`, naming an existing Log Analytics workspace with Microsoft
Sentinel enabled. The generated rules are disabled by default.

With an authenticated Azure CLI environment, deploy the template with:

```bash
az deployment group create \
  --resource-group <resource-group> \
  --template-file build/compile/sentinel/analytics-rules.arm.json \
  --parameters workspaceName=<workspace-name>
```

The starter uses the Microsoft XDR tables (`DeviceProcessEvents` and `DeviceRegistryEvents`),
which are available in Sentinel through the relevant Microsoft connectors. The AWS rule is
excluded until a reviewed Sentinel CloudTrail mapping is added. The live Sentinel lab validates
the KQL in the Azure Data Explorer Kusto emulator and checks the ARM JSON shape; it does not
prove Azure control-plane deployment or connector ingestion.

## Microsoft Defender XDR

There is no native deployment adapter in `detops` 0.1. `detops compile` generates one KQL file
per rule under `build/compile/microsoft_defender/queries/` and records it in the manifest. Use
those query files with your approved process:

- create/update custom detections in the Microsoft Defender portal;
- feed them into a Microsoft Sentinel or Defender repository deployment pipeline; or
- add a new adapter in `detops/deploy.py` for the Microsoft Graph or Azure API your organisation
  uses, with mocked-unit tests and a protected CI environment.

If you do not want to install the compatibility environment, run
`detops build --target splunk --target elastic --target wazuh` so the Microsoft targets are not
selected. Selecting Sentinel or Defender without `DETOPS_SIGMA_MICROSOFT` makes the compile fail
with a target-level error.

## Adding a deployment adapter

The reference implementations are [`deploy_splunk`, `deploy_elastic` and `deploy_wazuh`](../detops/src/detops/deploy.py).
A new adapter should:

1. accept a compiled manifest and a target name; validate the target's backend/artifact;
2. build a deterministic plan from compiled rule entries, respecting `enabled` and exclusions;
3. support `--dry-run` without requiring credentials or making network calls;
4. read credentials only from environment variables and never log them;
5. use a stable idempotency key (a rule ID or object name), update existing objects, and skip
   deletes unless a reviewed prune mode is explicitly added;
6. have unit tests with fake HTTP responses, including a failing response path;
7. be wired into the manual `detection-cd` workflow behind the protected environment.

## Manifest structure

The parts adapters rely on:

```json
{
  "schema_version": 1,
  "generated_at": "2026-12-14T00:00:00+00:00",
  "rules": [{"id": "...", "path": "windows/process_creation/...", "sha256": "..."}],
  "targets": {
    "splunk": {
      "backend": "splunk",
      "artifact": "splunk_savedsearches",
      "enabled": false,
      "schedule": {"cron": "*/5 * * * *", "earliest": "-10m", "latest": "now"},
      "counts": {"compiled": 8, "excluded": 0, "failed": 0},
      "artifacts": ["compile/splunk/savedsearches.conf"],
      "error": null,
      "rules": [
        {
          "id": "...",
          "title": "...",
          "status": "compiled",
          "query": "...",
          "query_file": "compile/splunk/queries/<id>.spl",
          "excluded_reason": null,
          "error": null
        }
      ]
    }
  }
}
```

A target-level `error` (for example, a missing compatibility environment) makes compilation fail
even if individual rule entries are present. Deployments refuse a manifest whose target has no
compiled rules or a target-level error.

## Secret handling

- Keep `SPLUNK_TOKEN`, `KIBANA_API_KEY`, `WAZUH_USERNAME`/`WAZUH_PASSWORD` and any Azure
  credentials in a protected GitHub environment, not in repository variables, and rotate them on
  a schedule or after staff changes.
- GitHub masks secret values in logs, but avoid printing environment variables or serializing
  request headers in custom steps.
- Pull-request and scheduled detection workflows never receive these secrets. Only the
  `detection-cd` deployment jobs attached to `detection-production` do.
- Prefer short-lived OIDC-issued credentials where your vendor supports them. Swapping the
  bearer/API-key headers for a short-lived token is a small adapter change.
- Treat the generated `build/compile/manifest.json` as sensitive in aggregate: it describes the
  detections and schedules you deploy. Artifacts are retained for 30 days in this starter.

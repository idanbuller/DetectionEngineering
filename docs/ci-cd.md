# CI/CD for detections

The repository ships eight workflows that form a complete Detection-as-Code loop: a pull-request
gate, a daily health job, package CI, a manually controlled deployment/release workflow, and four
self-contained live labs (Splunk, Elastic/Kibana, Wazuh and Sentinel). The older tool-specific
workflows remain.

| Workflow | File | Trigger | Purpose |
|---|---|---|---|
| `detection-gate` | [detection-gate.yml](../.github/workflows/detection-gate.yml) | every pull request, push to `main`, manual | Validate policy, run fixture tests, compile all targets, run offline health checks, build coverage, upload artifacts and comment on PRs |
| `detection-daily` | [detection-daily.yml](../.github/workflows/detection-daily.yml) | daily at 05:17 UTC, manual | Same full build every day, a SigmaHQ upstream-drift report, optional live health checks, plus opening/updating failure issues |
| `detops-package` | [detops-package.yml](../.github/workflows/detops-package.yml) | changes to `detops/**` or `requirements/**` | Lint, format-check and unit-test the control plane on Python 3.11–3.13 |
| `detection-cd` | [detection-cd.yml](../.github/workflows/detection-cd.yml) | manual, or tag push `detection-v*` | Build release bundle, publish a GitHub Release for tags, deploy to Splunk/Elastic/Wazuh when manually requested |
| `detection-live-splunk` | [detection-live-splunk.yml](../.github/workflows/detection-live-splunk.yml) | weekly (Monday), manual | Start disposable Splunk with generated credentials, validate queries, live health and deployment end to end; no vendor secrets |
| `detection-live-elastic` | [detection-live-elastic.yml](../.github/workflows/detection-live-elastic.yml) | weekly (Tuesday), manual | Start Elasticsearch and Kibana, validate EQL and live health, import rules with create/update checks; no vendor secrets |
| `detection-live-wazuh` | [detection-live-wazuh.yml](../.github/workflows/detection-live-wazuh.yml) | weekly (Thursday), manual | Start Wazuh manager, upload/restart via API, validate fixtures with `logtest`; no vendor secrets |
| `detection-live-sentinel` | [detection-live-sentinel.yml](../.github/workflows/detection-live-sentinel.yml) | weekly (Wednesday), manual | Run compiled KQL in the Kusto emulator and validate the Sentinel ARM template; no Azure secrets |
| existing tool CI | [spl-lint.yml](../.github/workflows/spl-lint.yml), [spltest.yml](../.github/workflows/spltest.yml), ... | path-filtered | Continue to test the original Splunk tool suite |

The gate deliberately has **no path filter**. If it had one, a docs-only pull request would leave
a required check permanently "waiting for status". The package and older tool workflows are
path-filtered and are best treated as advisory or as additional checks.

## Pull-request gate

Every pull request runs these steps on Ubuntu with Python 3.12:

1. Install `detops`, the primary Sigma toolchain and the compatibility-pinned Microsoft
   environment.
2. `detops doctor` — confirm each Sigma binary, backend and pipeline can convert a probe rule.
3. `detops validate` — enforce metadata, ATT&CK technique tags, test presence, and required
   positive/negative cases.
4. `detops test` — execute every fixture with `sigma match`, produce JUnit XML.
5. `detops compile` — convert every non-excluded rule for Splunk, Elastic, Wazuh, Sentinel and
   Microsoft Defender, producing `savedsearches.conf`, `detection-rules.ndjson`, Wazuh XML, the
   Sentinel ARM template, KQL files and the manifest.
6. `spl-lint --no-config --fail-on warning build/compile/splunk/queries` — lint the generated SPL
   with the repository's existing Splunk linter. Info-level leading wildcards are allowed; new
   warnings or errors fail the gate.
7. `detops health` — run offline health checks (fixture/source contracts, manifest and artifact
   integrity, unrendered template tokens, disabled-target reporting); append its Markdown to the
   job summary. Live vendor probes are not run on PRs.
8. `detops coverage` — write the ATT&CK Navigator layer, JSON data and Markdown summary; append the
   Markdown to the job summary.
9. Run `detops deploy splunk --dry-run`, `detops deploy elastic --dry-run` and
   `detops deploy wazuh --dry-run` to prove the manifest and native artifacts are usable by the
   deployment adapters without calling a vendor. The Sentinel artifact is validated by the live
   Sentinel lab.
10. Upload `build/` as the `detection-build` artifact (kept for 14 days).
11. For same-repository pull requests, create or update a coverage comment containing a hidden
    marker, so re-runs update the existing comment instead of adding noise. Fork pull requests
    skip the comment step because GitHub gives them a read-only token. Their tests still run.

To make this real, protect `main` and require the `gate` check from the `detection-gate` workflow. Add other checks
(for example `detops-package` and the older tool jobs) if you want them enforced. Do not mark a
path-filtered workflow as required unless you remove its `paths` filter or add an always-running
placeholder job.

Push-to-main runs the same build. It does not deploy; deployment is intentionally separate.

## Daily checks

`detection-daily` runs at 05:17 UTC every day or on demand. It runs the same doctor, policy,
fixture-test, compile, spl-lint, offline health, coverage and deployment dry-run steps as the PR
gate and uploads a 30-day artifact. Running the same tests on a schedule catches runner-image and
toolchain drift and gives the team a daily heartbeat for the detection content.

On failure, the `Open or update a daily-failure issue` step:

- ensures the label `detection-daily-failure` exists;
- finds an open issue with that label;
- adds a comment with the run URL, commit and trigger; or opens a new issue if none is open.

This makes the failure visible beyond a red Actions run without creating a new issue every day.
Close the issue once the build is green. The workflow keeps updating it while it is open.

### Upstream drift job

The daily workflow also has an `upstream-drift` job, running in parallel with the gate. It
installs only `detops`, clones SigmaHQ's `rules/` directory, and runs:

```bash
detops upstream --upstream "$RUNNER_TEMP/sigma-upstream/rules" --out-dir build/upstream
```

The command matches curated rules to upstream rules by Sigma `id` and compares the effective
date (the newest of `modified` and `date`). It writes `upstream-drift.md` and
`upstream-drift.json`, appends the Markdown to the job summary, and uploads both files as an
artifact. Possible results are up to date, update available, local rule newer, dates could not be
compared, and local-only (custom or removed upstream). The job is informational: updates do not
fail the daily build. Review the table, pull the upstream change into the rule and its fixtures,
and let the PR gate prove it. Pass `--fail-on-updates` if you later want to turn drift into a
hard gate.

### Live health job

The daily workflow's `live-health` job is optional and runs only when the repository variable
`DETOPS_LIVE_HEALTH_ENABLED` is `true`. It needs the successful build artifact from `gate`,
executes `detops health --live` behind the `detection-health` environment, caches the
volume/schema state, uploads the live report, and opens/updates an issue labelled
`detection-health-failure` on failure. Configure `detection-health` with read-only Splunk and/or
Elastic health credentials and set `DETOPS_LIVE_HEALTH_TARGETS` (default `splunk`; use
`splunk elastic` for both). The full setup, thresholds, state model and slide-derived check
catalog are in [health.md](health.md).

The daily gate and the PR gate do **not** execute attacks and have no vendor secrets. The live
health job receives read-only search credentials via its protected environment; it never deploys.
For attack-driven canary validation use the existing Splunk tools (`detval` runs an Atomic Red
Team test and verifies telemetry; `spltest` runs unit tests against a live Splunk) from a canary
runner with separate credentials and approvals. Do not add production secrets to the PR or daily
gate.

### Live Splunk lab workflow

`detection-live-splunk` is a separate, self-contained integration workflow that needs **no**
GitHub secrets. It runs weekly and on demand and:

1. installs `detops` and the Splunk/Elastic Sigma toolchain and compiles those two targets;
2. starts `splunk/splunk:10.6.2.5` on the runner with a random password generated for that run,
   and waits for the management API;
3. sends the fixture events through HEC with `examples/live-validation/run_splunk.py` and checks
   every compiled Splunk query against its positive and negative cases;
4. runs `detops health --live --target splunk` on the same real data;
5. exercises the deployment adapter with the generated local admin credentials: dry-run, create,
   then an idempotent second run that must update and create nothing;
6. uploads the query-validation, health and deployment logs as artifacts, and removes the
   disposable container even on failure.

The workflow uses the public Splunk image and Docker Hub. It is scheduled weekly rather than every
day because pulling/starting Splunk is relatively heavy; the PR and daily gates still run the
fast tests. Its first successful run (2026-12-14,
[run 49393636064](https://github.com/idanbuller/DetectionEngineering/actions/runs/49393636064))
indexed 27/27 fixtures, passed 8/8 compiled queries, reported 46 health checks (40 pass, 6
informational), and created 8 then updated 8 saved searches. If you mirror the image internally, point the workflow at that registry and pin the
digest for reproducibility. The local version of the same harness is documented in
[examples/live-validation/README.md](../examples/live-validation/README.md).

### Other self-contained live labs

All three labs use pinned image digests and generated, per-run credentials. They upload validation
logs and, where relevant, the compiled native artifact as workflow artifacts.

- **`detection-live-elastic`** starts Elasticsearch 8.19.1 and Kibana with security enabled,
  generates a `kibana_system` password and an API key through `prepare_elastic_lab.py`, creates
  fixture data streams, runs the EQL harness, runs live health against Elastic, and imports the
  NDJSON twice. The first import must report 7 created and the second 7 updated with no failures.
  On 2026-12-16 the local run and GitHub run
  [49863458077](https://github.com/idanbuller/DetectionEngineering/actions/runs/49863458077)
  passed 7/7 EQL queries with 24 query fixtures and 24 health fixtures; live health reported 39
  checks with 0 failures; and the two Kibana imports matched the expected 7-created/7-updated
  counts.
- **`detection-live-wazuh`** starts Wazuh manager 4.14.11, uploads the generated XML through the
  manager API, waits for the restart, repeats the overwrite and waits again, then runs every
  compiled rule through `logtest` with its fixtures. Windows rules are field-scoped, so the lab
  uses generic JSON fixtures without changing built-in ruleset files; AWS rules use the existing
  `amazon` group. The local run on 2026-12-16 passed 6/6 compiled rules across 20 fixture events;
  both API upload/restart cycles succeeded. The GitHub live run
  [49868487039](https://github.com/idanbuller/DetectionEngineering/actions/runs/49868487039)
  passed the same 6 rules.
- **`detection-live-sentinel`** starts the Azure Data Explorer Kusto emulator, loads the fixture
  rows into `DeviceProcessEvents` and `DeviceRegistryEvents`, runs the compiled KQL for every rule
  and checks that `analytics-rules.arm.json` has one scheduled resource per rule. The local run and
  GitHub run
  [49863468785](https://github.com/idanbuller/DetectionEngineering/actions/runs/49863468785)
  on 2026-12-16 passed 7/7 queries with 24 fixtures and produced a 7-resource ARM template. This
  is a Kusto-engine check, not an Azure control-plane deployment.

## Continuous delivery

`detection-cd` has two modes.

### Tag release

Push a tag matching `detection-v*`:

```bash
git tag detection-v2026.12.14
git push origin detection-v2026.12.14
```

The `build` job runs the full validation, test, compile and coverage flow. The `release` job then
packages `build/` as `detection-bundle.tar.gz` plus a SHA-256 checksum and publishes a GitHub
Release. The bundle contains:

- compiled queries and the unified manifest;
- Splunk `savedsearches.conf`;
- Elastic `detection-rules.ndjson`;
- Wazuh `detops_rules.xml`;
- Sentinel `analytics-rules.arm.json`;
- Microsoft Defender KQL files;
- coverage reports and JUnit XML.

Tag releases are artifacts, not deployments. This keeps versioning and production rollout
separate.

### Manual deployment

Run `detection-cd` from the Actions tab, or with the CLI:

```bash
gh workflow run detection-cd.yml -f targets="splunk elastic wazuh" -f dry_run=true
```

Inputs:

| Input | Default | Meaning |
|---|---|---|
| `targets` | empty | Comma/space-separated target names to deploy. Empty means build only. Supported adapters: `splunk`, `elastic`, `wazuh`. |
| `dry_run` | `true` | With `true`, the deploy job runs `detops deploy --dry-run`; no vendor API is called and secrets are not required. |

The deployment jobs run only on `workflow_dispatch` when the target name appears in `targets`.
They use the GitHub environment `detection-production`. Create that environment and configure
required reviewers, wait timers, and deployment branch restrictions according to your change
policy. The environment is where deployment approvals belong; GitHub will not grant the job
access to its secrets until the protection rules pass.

Recommended procedure:

1. Run the workflow with `dry_run=true` and inspect the job log plus the `detection-build`
   artifact. Confirm the desired rules are compiled and not excluded.
2. Run again with `dry_run=false` after the environment approval.
3. Confirm the vendor tenant receives the rules. Rules are created **disabled/not enabled** unless
   `enabled: true` is set in `detops.yml`. Enable them only after tuning and validation.

Deployment semantics:

- **Splunk:** each compiled rule becomes a saved search named `detops_<sigma-uuid>`. The adapter
  looks it up under `/servicesNS/{owner}/{app}/saved/searches`, creates it if missing, or updates
  it. Credentials come from `SPLUNK_URL` and `SPLUNK_TOKEN`; namespace and TLS variables are
  documented in [deploying.md](deploying.md). It never deletes searches.
- **Elastic:** the compiled NDJSON is sent to
  `/api/detection_engine/rules/_import?overwrite=true`. Credentials come from `KIBANA_URL` and
  `KIBANA_API_KEY`. The artifact is built from the manifest and the job does not recompile.
  It never deletes rules.
- **Wazuh:** the compiled XML is uploaded as `detops_rules.xml` with `overwrite=true` through
  the manager API, then the manager is restarted. Credentials come from `WAZUH_URL`,
  `WAZUH_USERNAME` and `WAZUH_PASSWORD`. It does not touch other rule files or delete rules.

The adapters are unit-tested with mocked HTTP, and the self-contained live labs exercise the real
Splunk, Elasticsearch/Kibana and Wazuh APIs on disposable instances. The public repository's CI
does not deploy to a persistent tenant; validate the contract in a non-production Splunk app,
Kibana space and Wazuh manager first. The Sentinel target produces an ARM template rather than a
native deploy adapter; deploy it with your approved Azure process.

### Environment variables, secrets and variables

In the `detection-production` environment or repository settings:

| Name | Kind | Used by | Notes |
|---|---|---|---|
| `SPLUNK_URL` | secret | Splunk deploy | Management URL, e.g. `https://splunk.example.com:8089` |
| `SPLUNK_TOKEN` | secret | Splunk deploy | Bearer authentication token with access to the target app |
| `SPLUNK_APP` | variable | Splunk deploy | App namespace, defaults to `search` |
| `SPLUNK_OWNER` | variable | Splunk deploy | Owner namespace, defaults to `nobody` |
| `SPLUNK_INSECURE` | variable | Splunk deploy | Set `true` only for a lab over self-signed TLS; prefer trusted certs |
| `KIBANA_URL` | secret | Elastic deploy | Kibana base URL |
| `KIBANA_API_KEY` | secret | Elastic deploy | Kibana API key with rules-management privileges |
| `KIBANA_SPACE` | variable | Elastic deploy | Optional Kibana space ID |
| `KIBANA_INSECURE` | variable | Elastic deploy | Set `true` only for a lab with self-signed TLS |
| `WAZUH_URL` | secret | Wazuh deploy | Manager API URL, e.g. `https://wazuh.example.com:55000` |
| `WAZUH_USERNAME` | secret | Wazuh deploy | Wazuh API user permitted to upload rules and restart the manager |
| `WAZUH_PASSWORD` | secret | Wazuh deploy | Password for that user |
| `WAZUH_INSECURE` | variable | Wazuh deploy | Set `true` only for a lab with self-signed TLS |

Do not put credentials in `detops.yml`, target pipelines, fixtures or examples. Pull-request
workflows never receive environment secrets.

### Deployment workflow permissions

The workflow has top-level `contents: read` and `actions: read`. The `release` job raises
`contents` to `write` only for creating a GitHub Release. Deployment jobs need the environment
secrets but no repository write permission. If your GitHub plan does not support environments,
the manual trigger and dry-run default still prevent accidental production changes, but you
should add an approval gate in your own process.

### Rolling back

Because rules are versioned source files, rollback is Git-native:

1. Revert the rule change or exclusion on `main`.
2. Let the gate pass and run `detection-cd` again for the affected target.
3. Splunk saved searches, Elastic rules and the Wazuh `detops_rules.xml` file are upserted; rules
   or custom files that no longer exist in the bundle are not deleted automatically. Disable or
   delete stale objects in the tenant, or add a reviewed prune operation to the adapter. Deleting
   detection rules automatically is intentionally not implemented.

For a fast incident response, disable a saved search/rule in the vendor UI first, then revert the
Git state.

## Using another CI system

The gate is not dependent on GitHub Actions. Any runner with Python 3.11+ can run the same
commands:

```bash
python -m pip install -r requirements/sigma-targets.txt -r requirements/test-tools.txt
python -m pip install -e ./detops -e ./spl-lint

# Optional Microsoft compatibility environment:
python -m venv .venv-microsoft
.venv-microsoft/bin/python -m pip install -r requirements/sigma-microsoft-xdr.txt
export DETOPS_SIGMA_MICROSOFT="$PWD/.venv-microsoft/bin/sigma"

detops doctor
detops validate
detops test --junit build/test-results.xml
detops compile
detops coverage
```

A portable pipeline has the same shape:

- **Pull request stage:** doctor, validate, test, compile all targets, lint generated SPL,
  coverage, deployment dry-runs. Archive `build/`.
- **Scheduled stage:** repeat the same build daily and notify on failure.
- **Deployment stage:** manual approval, then `detops deploy <target>` using a bundle from the
  build stage. Keep credentials in the CI system's protected secret store.

For example, GitLab CI can use a `python:3.12` image and the same commands; Jenkins can run them
from a Pipeline stage; Azure DevOps can run them in a `Bash@3` task. The only GitHub-specific
pieces are the composite setup action, artifact/release steps and PR comment. Replicate the
command order and artifact handoff, not the YAML itself.

## Local checks

Fast feedback before pushing:

```bash
detops validate
detops test --verbose
```

Install the pre-commit hook if you use pre-commit:

```bash
pre-commit install
```

It runs `detops validate`. Fixture tests are lightweight enough to run manually before every
push and are always run by CI.

## Keeping dependencies current

The Sigma toolchain is pinned in `requirements/`. Update pins in a dedicated PR and let the gate
run `detops doctor` plus compilation. Watch the compatibility note in
[targets.md](targets.md): a new pySigma/pySigma-backend-kusto release may allow the separate
Microsoft environment to be removed. Never update only the Kusto backend without checking
`sigma-cli` and pySigma compatibility.

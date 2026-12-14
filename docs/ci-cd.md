# CI/CD for detections

The repository ships four new workflows that form a complete Detection-as-Code loop: a
pull-request gate, a daily health job, package CI, and a manually controlled deployment/release
workflow. The older tool-specific workflows remain.

| Workflow | File | Trigger | Purpose |
|---|---|---|---|
| `detection-gate` | [detection-gate.yml](../.github/workflows/detection-gate.yml) | every pull request, push to `main`, manual | Validate policy, run fixture tests, compile all targets, build coverage, upload artifacts and comment on PRs |
| `detection-daily` | [detection-daily.yml](../.github/workflows/detection-daily.yml) | daily at 05:17 UTC, manual | Same full build every day, a SigmaHQ upstream-drift report, plus opening/updating a failure issue |
| `detkit-package` | [detkit-package.yml](../.github/workflows/detkit-package.yml) | changes to `detkit/**` or `requirements/**` | Lint, format-check and unit-test the control plane on Python 3.11–3.13 |
| `detection-cd` | [detection-cd.yml](../.github/workflows/detection-cd.yml) | manual, or tag push `detection-v*` | Build release bundle, publish a GitHub Release for tags, deploy to Splunk/Elastic when manually requested |
| existing tool CI | [spl-lint.yml](../.github/workflows/spl-lint.yml), [spltest.yml](../.github/workflows/spltest.yml), ... | path-filtered | Continue to test the original Splunk tool suite |

The gate deliberately has **no path filter**. If it had one, a docs-only pull request would leave
a required check permanently "waiting for status". The package and older tool workflows are
path-filtered and are best treated as advisory or as additional checks.

## Pull-request gate

Every pull request runs these steps on Ubuntu with Python 3.12:

1. Install `detkit`, the primary Sigma toolchain and the compatibility-pinned Microsoft
   environment.
2. `detkit doctor` — confirm each Sigma binary, backend and pipeline can convert a probe rule.
3. `detkit validate` — enforce metadata, ATT&CK technique tags, test presence, and required
   positive/negative cases.
4. `detkit test` — execute every fixture with `sigma match`, produce JUnit XML.
5. `detkit compile` — convert every non-excluded rule for Splunk, Elastic and Microsoft Defender,
   producing `savedsearches.conf`, `detection-rules.ndjson`, KQL files and the manifest.
6. `spl-lint --no-config --fail-on warning build/compile/splunk/queries` — lint the generated SPL
   with the repository's existing Splunk linter. Info-level leading wildcards are allowed; new
   warnings or errors fail the gate.
7. `detkit coverage` — write the ATT&CK Navigator layer, JSON data and Markdown summary; append the
   Markdown to the job summary.
8. Run `detkit deploy splunk --dry-run` and `detkit deploy elastic --dry-run` to prove the
   manifest and native artifacts are usable by the deployment adapters without calling a vendor.
9. Upload `build/` as the `detection-build` artifact (kept for 14 days).
10. For same-repository pull requests, create or update a coverage comment containing a hidden
    marker, so re-runs update the existing comment instead of adding noise. Fork pull requests
    skip the comment step because GitHub gives them a read-only token. Their tests still run.

To make this real, protect `main` and require the `detection-gate / gate` check. Add other checks
(for example `detkit-package` and the older tool jobs) if you want them enforced. Do not mark a
path-filtered workflow as required unless you remove its `paths` filter or add an always-running
placeholder job.

Push-to-main runs the same build. It does not deploy; deployment is intentionally separate.

## Daily checks

`detection-daily` runs at 05:17 UTC every day or on demand. It runs the same doctor, policy,
fixture-test, compile, spl-lint, coverage and deployment dry-run steps as the PR gate and uploads
a 30-day artifact. Running the
same tests on a schedule catches toolchain drift when images, dependency indexes or upstream
packages move, and gives the team a daily heartbeat for the detection content.

On failure, the `Open or update a daily-failure issue` step:

- ensures the label `detection-daily-failure` exists;
- finds an open issue with that label;
- adds a comment with the run URL, commit and trigger; or opens a new issue if none is open.

This makes the failure visible beyond a red Actions run without creating a new issue every day.
Close the issue once the build is green. The workflow keeps updating it while it is open.

### Upstream drift job

The daily workflow also has an `upstream-drift` job, running in parallel with the gate. It
installs only `detkit`, clones SigmaHQ's `rules/` directory, and runs:

```bash
detkit upstream --upstream "$RUNNER_TEMP/sigma-upstream/rules" --out-dir build/upstream
```

The command matches curated rules to upstream rules by Sigma `id` and compares the effective
date (the newest of `modified` and `date`). It writes `upstream-drift.md` and
`upstream-drift.json`, appends the Markdown to the job summary, and uploads both files as an
artifact. Possible results are up to date, update available, local rule newer, dates could not be
compared, and local-only (custom or removed upstream). The job is informational: updates do not
fail the daily build. Review the table, pull the upstream change into the rule and its fixtures,
and let the PR gate prove it. Pass `--fail-on-updates` if you later want to turn drift into a
hard gate.

The daily workflow does **not** execute attacks and has no vendor secrets. Live validation is a
separate, environment-owned concern. The repository's Splunk tools can add it: `detval` runs an
Atomic Red Team test on a canary and verifies telemetry in Splunk, and `spltest` can run unit
tests against a live Splunk. Run them from a canary runner in your environment, with separate
credentials and approvals; do not add production secrets to the PR or daily gate.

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
- Microsoft Defender KQL files;
- coverage reports and JUnit XML.

Tag releases are artifacts, not deployments. This keeps versioning and production rollout
separate.

### Manual deployment

Run `detection-cd` from the Actions tab, or with the CLI:

```bash
gh workflow run detection-cd.yml -f targets="splunk elastic" -f dry_run=true
```

Inputs:

| Input | Default | Meaning |
|---|---|---|
| `targets` | empty | Comma/space-separated target names to deploy. Empty means build only. Supported adapters: `splunk`, `elastic`. |
| `dry_run` | `true` | With `true`, the deploy job runs `detkit deploy --dry-run`; no vendor API is called and secrets are not required. |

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
   `enabled: true` is set in `detkit.yml`. Enable them only after tuning and validation.

Deployment semantics:

- **Splunk:** each compiled rule becomes a saved search named `detkit_<sigma-uuid>`. The adapter
  looks it up under `/servicesNS/{owner}/{app}/saved/searches`, creates it if missing, or updates
  it. Credentials come from `SPLUNK_URL` and `SPLUNK_TOKEN`; namespace and TLS variables are
  documented in [deploying.md](deploying.md). It never deletes searches.
- **Elastic:** the compiled NDJSON is sent to
  `/api/detection_engine/rules/_import?overwrite=true`. Credentials come from `KIBANA_URL` and
  `KIBANA_API_KEY`. The artifact is built from the manifest and the job does not recompile.
  It never deletes rules.

The adapters are unit-tested with mocked HTTP. The public repository's CI does not deploy to a
real tenant; validate the contract in a non-production Splunk app and Kibana space first.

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

Do not put credentials in `detkit.yml`, target pipelines, fixtures or examples. Pull-request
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
3. Splunk saved searches and Elastic rules are upserted; rules that no longer exist in the bundle
   are not deleted automatically. Disable or delete stale objects in the tenant, or add a
   reviewed prune operation to the adapter. Deleting detection rules automatically is
   intentionally not implemented.

For a fast incident response, disable a saved search/rule in the vendor UI first, then revert the
Git state.

## Using another CI system

The gate is not dependent on GitHub Actions. Any runner with Python 3.11+ can run the same
commands:

```bash
python -m pip install -r requirements/sigma-targets.txt -r requirements/test-tools.txt
python -m pip install -e ./detkit -e ./spl-lint

# Optional Microsoft compatibility environment:
python -m venv .venv-microsoft
.venv-microsoft/bin/python -m pip install -r requirements/sigma-microsoft-xdr.txt
export DETKIT_SIGMA_MICROSOFT="$PWD/.venv-microsoft/bin/sigma"

detkit doctor
detkit validate
detkit test --junit build/test-results.xml
detkit compile
detkit coverage
```

A portable pipeline has the same shape:

- **Pull request stage:** doctor, validate, test, compile all targets, lint generated SPL,
  coverage, deployment dry-runs. Archive `build/`.
- **Scheduled stage:** repeat the same build daily and notify on failure.
- **Deployment stage:** manual approval, then `detkit deploy <target>` using a bundle from the
  build stage. Keep credentials in the CI system's protected secret store.

For example, GitLab CI can use a `python:3.12` image and the same commands; Jenkins can run them
from a Pipeline stage; Azure DevOps can run them in a `Bash@3` task. The only GitHub-specific
pieces are the composite setup action, artifact/release steps and PR comment. Replicate the
command order and artifact handoff, not the YAML itself.

## Local checks

Fast feedback before pushing:

```bash
detkit validate
detkit test --verbose
```

Install the pre-commit hook if you use pre-commit:

```bash
pre-commit install
```

It runs `detkit validate`. Fixture tests are lightweight enough to run manually before every
push and are always run by CI.

## Keeping dependencies current

The Sigma toolchain is pinned in `requirements/`. Update pins in a dedicated PR and let the gate
run `detkit doctor` plus compilation. Watch the compatibility note in
[targets.md](targets.md): a new pySigma/pySigma-backend-kusto release may allow the separate
Microsoft environment to be removed. Never update only the Kusto backend without checking
`sigma-cli` and pySigma compatibility.

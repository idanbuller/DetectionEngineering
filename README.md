# Detection Engineering

**A vendor-neutral, Sigma-first Detection-as-Code starter kit.** Write a detection once in Sigma,
prove its logic with portable fixtures, compile it to Splunk, Elastic Security, Wazuh, Microsoft
Sentinel, Microsoft Defender XDR or another backend, and publish auditable artifacts from CI. For
teams starting a Detection-as-Code practice, this repository is a working control plane to fork
and tune rather than a collection of disconnected scripts.

[![detection-gate](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-gate.yml/badge.svg)](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-gate.yml)
[![detection-daily](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-daily.yml/badge.svg)](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-daily.yml)
[![detection-live-splunk](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-live-splunk.yml/badge.svg)](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-live-splunk.yml)
[![detection-live-elastic](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-live-elastic.yml/badge.svg)](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-live-elastic.yml)
[![detection-live-wazuh](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-live-wazuh.yml/badge.svg)](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-live-wazuh.yml)
[![detection-live-sentinel](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-live-sentinel.yml/badge.svg)](https://github.com/idanbuller/DetectionEngineering/actions/workflows/detection-live-sentinel.yml)

The original Splunk-focused tool suite (`spl-lint`, `synthlog`, `spltest`, `detval`, `detsim`,
`detcov`, `sigma2splunk`, `detections/`) is still here. The new layer (`detops`, canonical Sigma
rules, vendor-neutral fixtures and multi-target CI/CD) makes the workflow usable across SIEMs
and EDRs.

## What runs, and when

| Check | Pull request (`detection-gate`) | Daily (`detection-daily`) | Delivery (`detection-cd`) |
|---|---|---|---|
| Sigma metadata, policy and test-presence validation | yes | yes | yes |
| Fixture tests via pySigma's `sigma match` | yes | yes | yes |
| Multi-vendor compile: Splunk, Elastic, Wazuh, Sentinel, Microsoft Defender | yes | yes | yes |
| `spl-lint` on the generated Splunk queries | yes | yes | yes |
| Offline detection health checks (schema contracts, artifacts, tokens) | yes | yes | yes |
| Live Splunk/Elastic health checks | — | optional, daily | — |
| Live Splunk lab: real queries, health and deploy adapter | — | weekly (self-contained) | — |
| Live Elastic/Kibana lab: EQL, health and Kibana import | — | weekly (self-contained) | — |
| Live Wazuh lab: uploaded rules and `wazuh-logtest` fixtures | — | weekly (self-contained) | — |
| Live Sentinel lab: Kusto query validation and ARM template | — | weekly (self-contained) | — |
| ATT&CK Navigator layer and Markdown coverage | yes | yes | yes |
| SigmaHQ upstream drift report (by ID and date) | — | yes | — |
| PR coverage comment and uploaded artifacts | yes | — | — |
| Open/update an issue on failure | — | yes | — |
| Deploy to Splunk/Elastic/Wazuh | — | — | manual, protected environment |
| Publish release bundle | — | — | tags matching `detection-v*` |

Pull requests never receive vendor credentials and never run attack simulations. Native
deployment is an explicit, manually triggered action into the `detection-production` GitHub
environment. See [CI/CD](docs/ci-cd.md) for the full control flow.

## Quick start

Install the two Sigma toolchains and `detops` (Linux/macOS shown; on Windows use
`.venv\Scripts\` and `.venv-microsoft\Scripts\`):

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements/sigma-targets.txt -r requirements/test-tools.txt
python -m pip install -e ./detops -e ./spl-lint

# Compatibility environment for the Microsoft Kusto backend (see docs/targets.md).
python -m venv .venv-microsoft
.venv-microsoft/bin/python -m pip install -r requirements/sigma-microsoft-xdr.txt
export DETOPS_SIGMA_MICROSOFT="$PWD/.venv-microsoft/bin/sigma"

detops doctor                  # check Sigma binaries, backends and pipelines
detops build                   # validate, fixture-test, compile, and report coverage
spl-lint --no-config --fail-on warning build/compile/splunk/queries
```

If you only want Splunk, Elastic and Wazuh, skip the compatibility environment and target them
explicitly:

```bash
detops build --target splunk --target elastic --target wazuh
```

Useful individual commands:

```bash
detops validate
detops test --verbose
detops compile
detops coverage
detops health
detops deploy splunk --dry-run
detops deploy wazuh --dry-run
```

With read-only vendor credentials, run the live health probes:

```bash
detops health --live --target splunk
detops health --live --target elastic
```

`detops build` produces `build/compile/manifest.json`, native artifacts, query files, coverage
reports, offline health reports and (with `--junit`) JUnit results. The flow is deliberately
offline until you deploy: nothing in the check/test/compile path needs a SIEM tenant. Health
checks can then be promoted from offline to live, including source volume, ingestion latency,
required fields, future timestamps, event codes, volume trend and three-run schema drift. See
[Detection health](docs/health.md).

## Why this is vendor neutral

- **One rule language.** Sigma is the source of truth. SPL, EQL, KQL and vendor objects are
  generated and are never edited by hand.
- **Tests are vendor neutral.** A fixture is an event object plus `expect: match` or
  `expect: no_match`. It is executed by pySigma's official matching engine, not by a
  vendor-specific query.
- **Conversion is the ecosystem's where an official backend exists.** `detops` calls the official
  `sigma` CLI and installed pySigma backends for Splunk, Elastic and Azure Monitor/Defender KQL.
  Wazuh has no official pySigma backend, so `detops` ships a reviewed, fail-closed native compiler
  for the Windows/Sysmon and AWS CloudTrail subset it can render faithfully.
- **Vendor differences stay in target configuration.** Field mappings, index overlays, schedules
  and explicit exclusions live in `detops.yml` and pipeline YAML.
- **No proprietary service is required.** A laptop, a Git repository and any CI runner that can
  execute shell commands are enough for the core loop.
- **Exceptions are visible.** A rule that cannot be mapped to a target is listed under that
  target's `exclude` with a reason and appears in compile counts and coverage.

A passing fixture does not prove a query works on production data. The three layers are
deliberately separate: fixture tests prove rule logic, compilation proves translation, and the
self-contained live labs prove the compiled queries against real engines where available. See
[Architecture](docs/architecture.md) and [live validation](examples/live-validation/README.md).

## Curated detection pack

The canonical pack is eight current Sigma rules across Windows, Linux, macOS and AWS, each with
positive and negative fixtures:

| Rule | ATT&CK | Level | Splunk | Elastic | Wazuh | Sentinel | Defender |
|---|---|---|---|---|---|---|---|---|
| Process Memory Dump Via Comsvcs.DLL | T1003.001, T1036 | high | yes | yes | yes | yes | yes |
| Suspicious Encoded PowerShell Command Line | T1059.001 | high | yes | yes | yes | yes | yes |
| Suspicious Microsoft Office Child Process | T1047, T1204.002, T1218.010 | high | yes | yes | yes | yes | yes |
| Shadow Copies Deletion Using Operating Systems Utilities | T1070, T1490 | high | yes | yes | yes | yes | yes |
| AMSI Disabled via Registry Modification | T1685 | high | yes | yes | yes | yes | yes |
| Suspicious Download and Execute Pattern via Curl/Wget | T1059.004, T1203 | high | yes | yes | excluded | yes | yes |
| AWS Successful Console Login Without MFA | T1078.004 | medium | yes | excluded | yes | excluded | excluded |
| Clipboard Access Via OSAScript | T1115, T1059.002 | medium | yes | yes | excluded | yes | yes |

The exclusions are intentional and carry reasons in [`detops.yml`](detops.yml). Elastic and the
Microsoft targets do not yet have reviewed AWS CloudTrail table/field mappings. Wazuh's auditd
decoder has no single command-line field, and its osquery process decoder has no parent executable
path, so the Linux and macOS rules are not emitted into that target. `detops compile` and the
coverage report show each exclusion rather than silently emitting unmapped queries.

Every rule is attributed in [`rules/NOTICE`](rules/NOTICE), keeps its original SigmaHQ `author`,
`date`, `modified`, `references` and ATT&CK tags, and is licensed under DRL 1.1
([`rules/LICENSE`](rules/LICENSE)). Test fixtures are synthetic and use documentation IP ranges.

## Repository map

| Path | What it is |
|---|---|
| [`rules/`](rules/) | Canonical Sigma rules (source of truth) |
| [`tests/`](tests/) | Vendor-neutral `*.test.yml` fixtures with inline events |
| [`pipelines/`](pipelines/) | Splunk CIM/index overlays and Elastic ECS mappings |
| [`health/`](health/) | Health check catalog, source contracts, target field contracts |
| [`detops.yml`](detops.yml) | Policy, target definitions, schedules, exclusions, health thresholds |
| [`detops/`](detops/) | Python control plane and its unit tests |
| [`requirements/`](requirements/) | Pinned Sigma toolchains and test tools |
| [`.github/workflows/`](.github/workflows/) | PR gate, daily job, CD/release, package CI |
| [`docs/`](docs/) | Architecture, testing, targets, deployment, health and operating model |
| [`examples/end-to-end/`](examples/end-to-end/) | The original offline, narrated Splunk macOS walkthrough |
| [`examples/live-validation/`](examples/live-validation/) | Self-contained Splunk, Elastic/Kibana, Wazuh and Sentinel/Kusto harnesses |
| [`detections/`](detections/), `spl-lint/`, `spltest/`, ... | Existing Splunk-focused tool suite |

Generated output lives in `build/` and is gitignored. At a glance:

```text
build/compile/
├── manifest.json                       # the deployment contract
├── splunk/savedsearches.conf           # native Splunk artifact
├── elastic/detection-rules.ndjson      # Kibana import artifact
├── wazuh/detops_rules.xml              # Wazuh 4.x manager rules
├── sentinel/analytics-rules.arm.json   # Sentinel scheduled-rule ARM template
└── microsoft_defender/queries/*.kql    # Defender XDR query files
build/coverage/attack-navigator.json    # ATT&CK Navigator layer
build/coverage/coverage.md              # human-readable summary
build/health/health.json                # offline/live health results
build/health/health.md                  # health summary for humans and job summaries
build/health/state.json                 # volume baselines + three-run schema drift state (live)
```

## CI/CD in one minute

- **Pull request:** `.github/workflows/detection-gate.yml` installs all targets, runs
  `detops doctor`, `validate`, `test`, `compile`, `spl-lint`, offline health checks and
  `coverage`, uploads `build/`, and updates one coverage comment on same-repository PRs. The
  workflow has no path filter so it can be a reliable required status check.
- **Daily:** `.github/workflows/detection-daily.yml` runs the same gate at 05:17 UTC and opens or
  updates an issue labelled `detection-daily-failure` on failure. A second job compares the eight
  curated rules with a fresh SigmaHQ clone and publishes an upstream-drift report without
  blocking the build. An optional `live-health` job, enabled by repository variable
  `DETOPS_LIVE_HEALTH_ENABLED`, runs Splunk/Elastic health probes behind the `detection-health`
  environment and keeps volume/schema state in the Actions cache.
- **Delivery:** `.github/workflows/detection-cd.yml` builds and publishes a release bundle for
  `detection-v*` tags. Manual dispatch can deploy to Splunk, Elastic and/or Wazuh after the
  `detection-production` environment's protection rules pass. Dry-run is the default.
- **Live labs:** `.github/workflows/detection-live-splunk.yml` starts a disposable Splunk with
  generated credentials, sends fixtures over HEC, runs compiled queries, live health and
  create/update deployment. The matching Elastic lab starts Elasticsearch and Kibana and runs
  EQL, live health and Kibana rule import; the Wazuh lab uploads rules through the manager API and
  runs real `logtest` fixtures; the Sentinel lab runs compiled KQL in the Kusto emulator and
  validates the ARM template. All four need no vendor secrets and run weekly and on demand.
- **First live runs:** [Splunk](https://github.com/idanbuller/DetectionEngineering/actions/runs/49393636064),
  [Elastic](https://github.com/idanbuller/DetectionEngineering/actions/runs/49863458077),
  [Wazuh](https://github.com/idanbuller/DetectionEngineering/actions/runs/49868487039) and
  [Sentinel](https://github.com/idanbuller/DetectionEngineering/actions/runs/49863468785) passed.
- **Control plane:** `.github/workflows/detops-package.yml` lints and unit-tests `detops` on
  Python 3.11–3.13.

Configure the environment, secrets and branch protection as described in
[CI/CD](docs/ci-cd.md) and [Deploying](docs/deploying.md). Native deployment adapters exist for
Splunk, Elastic and Wazuh. The Sentinel target produces an ARM template, and Microsoft Defender
output is KQL plus manifest query files for your approved Microsoft deployment path.

## The existing Splunk-focused tool suite

| Project | What it does |
|---|---|
| [detections/](detections/) | A generic catalog of detection-as-code converted from public Sigma rules, plus `import.sh` to bring in more at scale, mapped to your indexes and filtered to the data you collect. |
| [sigma2splunk](sigma2splunk/) | Converts Sigma rules to Splunk SPL and detection-as-code, mapped to indexes/CIM fields and filtered to the data you actually collect. Emitted queries are validated with spl-lint. |
| [spl-lint](spl-lint/) | Linter for Splunk SPL that catches queries which run fine but silently return wrong results, plus slow or truncated queries. CLI, GitHub Action and pre-commit hook. |
| [synthlog](synthlog/) | Synthetic security logs with injected attack scenarios and ground truth. YAML users/hosts/sources produce files, HEC events or a self-contained `makeresults` search. |
| [spltest](spltest/) | Unit tests for Splunk detections: runs a detection's own SPL against a synthlog dataset inline and scores attacks caught, missed and false positives. JUnit output. |
| [detval](detval/) | Continuous detection validation (purple team as code): runs an ATT&CK technique on a canary and polls Splunk for telemetry, notable or risk events. Gated execution and validation latency. |
| [detsim](detsim/) | Generates a hit for every detection or, where it cannot, a simulation guide pointing at the matching Atomic Red Team test. |
| [detcov](detcov/) | Honest ATT&CK coverage: combines rule presence, data-source health and detval results into one Navigator layer. Surfaces rules on dead data and failed validation. |

The tools remain independently installable. The original POC and offline walkthrough still work:

```bash
pip install ./spl-lint ./synthlog ./spltest ./detval ./detcov ./sigma2splunk
examples/end-to-end/run.sh
./poc.sh
```

For the new multi-vendor flow, start with [docs/targets.md](docs/targets.md) and
[docs/testing.md](docs/testing.md).

## Documentation

- [Architecture and trust boundaries](docs/architecture.md)
- [Writing and running fixture tests](docs/testing.md)
- [Targets, pipelines and Sigma compatibility](docs/targets.md)
- [CI/CD workflows and branch protection](docs/ci-cd.md)
- [Deploying to Splunk, Elastic and Wazuh](docs/deploying.md)
- [Detection health checks and the slide-derived catalog](docs/health.md)
- [Live validation labs for Splunk, Elastic/Kibana, Wazuh and Sentinel](examples/live-validation/README.md)
- [Operating model, metrics and next ideas](docs/operating-model.md)
- [Contributing](CONTRIBUTING.md) and [Security](SECURITY.md)

## Contributing

Add a rule and its fixtures, run `detops validate && detops test && detops compile`, and open a
pull request. See [CONTRIBUTING.md](CONTRIBUTING.md) for the rule checklist and how to add a
target or adapter. Report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

Repository tooling and original content: MIT. Curated Sigma rules under `rules/`: DRL 1.1
([`rules/LICENSE`](rules/LICENSE)). See individual tool directories for their licenses.

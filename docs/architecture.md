# Architecture

This repository is a **Detection-as-Code control plane**, not a SIEM. Sigma is the source of
truth. Humans review small, portable detection rules; CI proves their logic with events, checks
that every target can translate them, and publishes native artifacts. A protected workflow then
deploys those artifacts when a team asks for it.

## Design principles

1. **Sigma is the only source of detection logic.** No SPL, EQL, KQL, saved-search JSON or
   vendor rule object is edited by hand. Vendor files under `build/` are generated.
2. **Tests describe behaviour, not a query language.** Fixtures are ordinary event objects and
   assertions (`match` / `no_match`). They do not contain Splunk, Elastic or Kusto syntax, so a
   rule's test survives a change of SIEM.
3. **Translation is delegated to the Sigma ecosystem where it exists.** `detops` calls the
   official `sigma` CLI (pySigma) for Splunk, Elastic and the Microsoft Kusto pipelines. Wazuh has
   no official pySigma backend, so the repository maintains one small, fail-closed native compiler
   for the reviewed Wazuh 4.x subset and tests it against a real manager. New pySigma backends
   are installed as plugins and declared in `detops.yml`.
4. **Vendor differences live in configuration.** Index/sourcetype overlays, ECS field mappings,
   schedules, severity scores, and explicit target exclusions are target config or pipeline YAML.
   They never leak into a Sigma rule.
5. **Every exception is explicit and reviewable.** If a rule cannot be compiled for a target, it
   must be listed under that target's `exclude` with a reason and reviewed like code.
6. **PR checks are safe; deployment is deliberate.** Pull request jobs never receive secrets and
   never execute attacks. Native deployment is manual (`workflow_dispatch`) into a protected
   GitHub environment.

## Pipeline

```mermaid
flowchart LR
    R[Sigma rules<br/>rules/**/*.yml] --> V[validate<br/>metadata, policy, tests]
    R --> T[test<br/>fixtures + sigma match]
    R --> C[compile<br/>pySigma or native Wazuh compiler]
    P[Target pipeline YAMLs<br/>indexes, field maps] --> C
    V --> G[PR gate]
    T --> G
    C --> A[Splunk savedsearches.conf]
    C --> B[Elastic detection-rules.ndjson]
    C --> W[Wazuh detops_rules.xml]
    C --> SN[Sentinel analytics-rules.arm.json]
    C --> D[Defender KQL query files]
    C --> M[build/compile/manifest.json]
    R --> COV[coverage<br/>ATT&CK Navigator + Markdown]
    M --> COV
    R --> H[health<br/>fixture contracts + artifact checks]
    M --> H
    LIVE[Live Splunk / Elastic] <--> H
    H --> G
    A --> S[detops deploy splunk]
    B --> E[detops deploy elastic]
    W --> WD[detops deploy wazuh]
    SN --> AZ[Azure ARM deployment<br/>or Sentinel repository pipeline]
    D --> REL[release bundle / Defender portal]
    T --> DAI[detection-daily<br/>+ failure issue]
    H --> DAI
    DAI --> LH[optional live health<br/>+ 3-run schema state]
    LIVE --> LH
```

## What each stage proves

| Stage | Question answered | What it does **not** prove |
|---|---|---|
| `detops validate` | Is the rule well-formed, owned, tagged, documented and covered by both a positive and a negative fixture? | That the logic is correct or the query is valid in a vendor product |
| `detops test` | Does the Sigma logic match the intended events and reject the look-alikes? | That a field mapping, index name or schedule is right |
| `detops compile` | Can the configured Sigma converter/pipeline (or the native Wazuh compiler) translate the rule, and do native artifacts get produced? | That the generated query returns the right results on real data |
| `detops deploy` | Were the compiled objects accepted by the vendor API? | That they are tuned, enabled or free of false positives |
| `detops health` (offline) | Do fixtures exercise the source contracts; are the compiled manifest, query files and native artifacts intact; are there unresolved tokens? | That the live source is healthy |
| `detops health --live` | Are data, fields, event codes, volume, timestamps and schema still healthy for the target? | That a specific malicious behaviour would be detected |
| `examples/live-validation/run_*.py` | Do compiled queries/rules return the positive fixtures and reject the negative ones in a real engine (Splunk, Elasticsearch, Wazuh `logtest`, Kusto emulator)? | Production tuning, canary behaviour or cross-vendor parity |
| Live validation (canary) | Did an authorised technique produce the expected telemetry and alert on a canary? | Ongoing data-source health, which needs continuous monitoring |

The repository includes `spltest` for live Splunk unit tests with synthetic logs, `detval` for
canary-based validation, and `detcov` for combining rule presence with data-source health and
validation results. They remain Splunk-oriented. `detops health` adds a vendor-neutral health
catalog, source contracts and Splunk/Elastic probes; canary validation per target remains a
separate, environment-owned activity. See [health.md](health.md).

## Package layout

```text
detops.yml                 # repository policy + target definitions
rules/                     # curated Sigma rules (source of truth)
tests/                     # *.test.yml fixtures with inline events
pipelines/splunk/          # local CIM field mapping + index overlay
pipelines/elastic/         # local ECS mappings for Unix process telemetry
health/                    # health catalog + source/target field contracts
detops/                    # Python control plane (CLI + tests)
requirements/              # pinned Sigma toolchains and test tools
examples/live-validation/  # Splunk, Elastic/Kibana, Wazuh and Sentinel/Kusto harnesses
.github/actions/           # reusable setup composite action
.github/workflows/         # gate, daily, CD, package CI and weekly live labs
docs/                      # operating and extension documentation
build/                     # generated, gitignored
```

The older Splunk-focused tools (`spl-lint`, `synthlog`, `spltest`, `detval`, `detsim`, `detcov`,
`sigma2splunk`, `detections/`) stay at the root and work as before. `detops` does not replace
them; it supplies the vendor-neutral layer they lack. The one intentional cross-tool check is
`spl-lint` running over the Splunk queries generated by `detops compile`.

## Build artifacts

```text
build/
├── compile/
│   ├── manifest.json                 # all targets, per-rule queries, exclusions, counts
│   ├── splunk/
│   │   ├── savedsearches.conf        # native Splunk artifact
│   │   ├── manifest.json
│   │   └── queries/<rule-id>.spl
│   ├── elastic/
│   │   ├── detection-rules.ndjson    # Kibana rule import artifact
│   │   ├── manifest.json
│   │   └── queries/<rule-id>.eql
│   ├── wazuh/
│   │   ├── detops_rules.xml          # Wazuh 4.x manager rules
│   │   ├── manifest.json
│   │   └── queries/<rule-id>.xml
│   ├── sentinel/
│   │   ├── analytics-rules.arm.json  # Sentinel scheduled-rule ARM template
│   │   ├── manifest.json
│   │   └── queries/<rule-id>.kql
│   └── microsoft_defender/
│       ├── manifest.json
│       └── queries/<rule-id>.kql
├── coverage/
│   ├── attack-navigator.json
│   ├── coverage.json
│   └── coverage.md
├── health/
│   ├── health.json                   # offline/live check results + catalog view
│   ├── health.md                     # job-summary Markdown
│   └── state.json                    # volume baselines + 3-run schema drift (live)
└── test-results.xml                  # when --junit is used
```

`build/compile/manifest.json` is the deployment contract. It records the source rule hash, target
settings, compiled query text, query file, exclusion reasons, errors and artifact paths. The
Splunk, Elastic and Wazuh adapters read it; none re-runs conversion. Sentinel and Defender consume
the generated artifacts through their approved deployment paths.

## Field mapping and environment overlays

A Sigma rule uses Sigma's generic field names. Real telemetry has local names and an index or
index pattern. The target pipeline list bridges that gap:

- **Splunk:** the official `splunk_windows` pipeline supplies Windows log-source conditions and
  Sysmon/Windows source hints. `pipelines/splunk/field_mappings.yml` maps rule fields to the
  starter's CIM-ish names (`Image` -> `process`, `CommandLine` -> `cmdline`, ...), and
  `pipelines/splunk/env.yml` adds `index=security`. Edit the right-hand side and index for your
  environment.
- **Elastic:** the official `ecs_windows` pipeline maps Windows fields to ECS.
  `pipelines/elastic/field_mappings.yml` adds ECS mappings for Linux and macOS process telemetry.
  Index patterns are set per target in `detops.yml` and injected into the NDJSON.
- **Wazuh 4.x:** the native compiler maps reviewed Windows/Sysmon fields to `win.eventdata.*` and
  AWS CloudTrail fields to `aws.*`, scopes Windows rules by provider/event ID and AWS rules by
  the `amazon` group plus integration/source fields, expands disjunctions into sibling rules and
  emits negations as Wazuh `negate="yes"` conditions.
- **Sentinel / Microsoft Defender XDR:** the compatibility environment uses the `microsoft_xdr`
  pipeline from the Kusto backend, which maps process, registry and cloud sources to Microsoft
  tables. Sentinel then wraps each KQL query in a scheduled analytics-rule ARM resource; Defender
  keeps the per-rule `.kql` files for its own deployment path.

`detops doctor` converts a tiny probe rule through every configured target. It catches missing
backends, broken plugins and invalid pipeline YAML before the real corpus runs.

### Why some rules are excluded from a target

Vendor portability of the **rule** is not the same as ready-made **field parity** for every
target. The starter pack ships an AWS CloudTrail rule that compiles to Splunk and Wazuh, but the
Elastic, Sentinel and Defender targets list it under `exclude` with a reason because this
repository does not yet contain reviewed AWS mappings for those tables. Wazuh excludes the Linux
and macOS rules because its auditd/osquery decoders do not expose the fields those rules require.
Those decisions are visible in `detops compile`, the manifest and the coverage report. To add
support, write and review a pipeline or field mapping, remove the exclusion, and add
target-specific verification for it. Silent fall-through to unmapped fields is exactly what this
design tries to avoid.

## Sigma toolchain compatibility

Sigma CLI backends are independent plugins, and they do not always support the same pySigma
major version. As of 2026-12-14:

- `sigma-cli 4.2.0` (pySigma 2.4.0) works with the Splunk and Elasticsearch backends. It provides
  `sigma match`, which powers the fixture tests.
- The published Kusto backend works with sigma-cli 3.1.0 / pySigma 1.5.x, not with pySigma 2.x.
  It therefore lives in a separate virtual environment
  (`requirements/sigma-microsoft-xdr.txt`) and is selected by `DETOPS_SIGMA_MICROSOFT`.
- This is intentionally encoded in files and CI rather than hidden in a wiki page. Remove the
  compatibility environment when the Kusto plugin supports pySigma 2.x.

## Long-term shape

The control plane is intentionally small. Likely extensions, in priority order:

1. Live validation for more targets: Wazuh 5 Sigma-YAML rules and Defender advanced-hunting
   queries, plus canary-based validation. Self-contained Splunk, Elastic/Kibana, Wazuh 4.x and
   Sentinel/Kusto harnesses already exist.
2. More executed health checks from [health/catalog.yml](../health/catalog.yml), especially
   `dead_silence`, scheduler checks, field-value drift, host drift and lookup/macro checks.
3. Native deployment adapters for Microsoft Defender custom detections and other backends that
   expose an API.
4. Sigma correlation rule support, which requires additional matcher and backend work.
5. Automatic maintenance PRs driven by the daily upstream-drift report (the report itself is
   implemented; opening a PR remains a manual follow-up).
6. Tenant-specific policy packs (required tags, owners, SLA metadata) layered over `detops.yml`.

None of these changes the invariant: the source rule remains portable Sigma, and vendor
specifics stay in adapters, pipelines and configuration.

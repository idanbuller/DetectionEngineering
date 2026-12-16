# detops

`detops` is the vendor-neutral control plane for this repository. Sigma rules are the source of
truth; `detops` validates them, executes their fixture tests with the pySigma matching engine,
compiles them for multiple SIEMs, produces coverage reports, runs offline and live detection
health checks, and deploys vetted artifacts.

It calls the official `sigma` CLI for Splunk, Elastic and the Microsoft Kusto pipelines. Wazuh
has no official pySigma backend, so `detops` includes one small, fail-closed native compiler for
the reviewed Wazuh 4.x XML subset. Adding a pySigma backend remains a plugin install plus a target
definition.

## Commands

| Command | Purpose |
|---|---|
| `detops doctor` | Check that the configured targets and their Sigma binaries/pipelines are usable |
| `detops validate` | Enforce rule metadata, ATT&CK tagging, test presence, and fixture shape |
| `detops test` | Run every fixture against its Sigma rule with `sigma match`; optional JUnit output |
| `detops compile` | Compile rules to each target and write queries plus native artifacts |
| `detops coverage` | Build an ATT&CK Navigator layer and a Markdown coverage report |
| `detops upstream` | Compare curated rules with an upstream SigmaHQ rules checkout by ID/date |
| `detops health` | Run offline detection health checks, or live Splunk/Elastic probes with `--live` |
| `detops build` | Validate, test, compile, and report coverage in one command |
| `detops deploy` | Deploy compiled artifacts to Splunk, Elastic or Wazuh (dry-run supported) |

Run `detops <command> --help` for options. The repository-level documentation is the better
starting point: [`docs/ci-cd.md`](../docs/ci-cd.md), [`docs/targets.md`](../docs/targets.md) and
[`docs/health.md`](../docs/health.md).

## License

MIT. See the repository [LICENSE](../LICENSE).

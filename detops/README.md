# detops

`detops` is the vendor-neutral control plane for this repository. Sigma rules are the source of
truth; `detops` validates them, executes their fixture tests with the pySigma matching engine,
compiles them for multiple SIEMs, produces coverage reports, runs offline and live detection
health checks, and deploys vetted artifacts.

It intentionally calls the official `sigma` CLI instead of reimplementing query conversion. That
keeps the repository aligned with the Sigma ecosystem and lets you add any pySigma backend your
stack uses.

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
| `detops deploy` | Deploy compiled artifacts to Splunk or Elastic (dry-run supported) |

Run `detops <command> --help` for options. The repository-level documentation is the better
starting point: [`docs/ci-cd.md`](../docs/ci-cd.md), [`docs/targets.md`](../docs/targets.md) and
[`docs/health.md`](../docs/health.md).

## License

MIT. See the repository [LICENSE](../LICENSE).

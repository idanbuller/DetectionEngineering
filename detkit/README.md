# detkit

`detkit` is the vendor-neutral control plane for this repository. Sigma rules are the source of
truth; `detkit` validates them, executes their fixture tests with the pySigma matching engine,
compiles them for multiple SIEMs, produces coverage reports, and deploys vetted artifacts.

It intentionally calls the official `sigma` CLI instead of reimplementing query conversion. That
keeps the repository aligned with the Sigma ecosystem and lets you add any pySigma backend your
stack uses.

## Commands

| Command | Purpose |
|---|---|
| `detkit doctor` | Check that the configured targets and their Sigma binaries/pipelines are usable |
| `detkit validate` | Enforce rule metadata, ATT&CK tagging, test presence, and fixture shape |
| `detkit test` | Run every fixture against its Sigma rule with `sigma match`; optional JUnit output |
| `detkit compile` | Compile rules to each target and write queries plus native artifacts |
| `detkit coverage` | Build an ATT&CK Navigator layer and a Markdown coverage report |
| `detkit upstream` | Compare curated rules with an upstream SigmaHQ rules checkout by ID/date |
| `detkit build` | Validate, test, compile, and report coverage in one command |
| `detkit deploy` | Deploy compiled artifacts to Splunk or Elastic (dry-run supported) |

Run `detkit <command> --help` for options. The repository-level documentation is the better
starting point: [`docs/ci-cd.md`](../docs/ci-cd.md) and [`docs/targets.md`](../docs/targets.md).

## License

MIT. See the repository [LICENSE](../LICENSE).

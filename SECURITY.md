# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security vulnerability. Use GitHub's private
vulnerability reporting feature for this repository (Security → Advisories → Report a
vulnerability), or contact the repository maintainer directly. Include:

- the affected tool, workflow or file;
- a minimal reproduction or proof of concept;
- the impact you believe it has;
- any suggested fix.

We will acknowledge the report, investigate it and coordinate disclosure. Detection content may
itself be security-sensitive (for example, a rule that exposes an internal index name or a
detection bypass). Treat it with the same care.

## Supported versions

This is a starter repository, not a versioned product. Security fixes land on `main` and in tagged
`detection-v*` releases. Fork maintainers are responsible for keeping their pinned dependencies
and CI actions current.

## The CI security model

- **Pull requests do not receive deployment secrets.** Only `detection-cd` deployment jobs in the
  `detection-production` environment receive Splunk/Elastic credentials, and those jobs run from
  manual workflow dispatch after GitHub environment protection rules pass. Forked PRs never get
  these secrets.
- **PR jobs do not execute attack payloads.** Fixture tests send JSON events to the pySigma
  matching engine. Live validation with `detval` is a separate, environment-owned activity; do
  not run it on shared runners or against production systems.
- **Forked PRs get a read-only GitHub token.** The coverage comment step skips fork PRs; all
  content checks still run.
- **GitHub Actions are referenced by major version.** If your threat model requires immutable
  actions, pin them to reviewed commit SHAs. Review `dependabot`/Dependabot-style updates in a
  separate PR.
- **Sigma rules are treated as untrusted input.** The workflows do not pass flags that permit
  external data source loading, template variable expansion or arbitrary commands. Do not add
  `--allow-external-sources` or enable template variables for pull-request code. Only install
  pySigma backends you have reviewed.
- **Deployment output is sensitive in aggregate.** `build/` contains your detection logic,
  schedules, field mappings and manifest. Artifacts are retained for a limited time; treat access
  to them accordingly. Do not upload them to public locations.

## Deployment credentials

- Store `SPLUNK_URL`, `SPLUNK_TOKEN`, `KIBANA_URL` and `KIBANA_API_KEY` as protected environment
  secrets, not repository variables or files. Use minimum-privilege service accounts/API keys.
- Keep TLS verification enabled. `SPLUNK_INSECURE` and `KIBANA_INSECURE` exist for lab use and
  should not be set in production.
- Rotate credentials on a schedule and after any suspected exposure. Prefer short-lived/OIDC
  credentials if your vendor supports them.
- Do not log request headers, tokens or raw response bodies that may contain sensitive data.
  Adapter errors print only a bounded response excerpt.

## Reporting false positives and bypasses

A false positive is a quality bug, not necessarily a security vulnerability. Open a normal issue
or PR with a negative fixture. A detection **bypass** that defeats an existing rule should be
reported as a detection engineering issue with the affected rule ID, the observed event and the
technique. If the bypass also affects the CI/CD or deployment tooling itself, use the private
vulnerability reporting process above.

## Out of scope

- The effectiveness of a rule against all possible threat actors. No detection is complete.
- Vulnerabilities in third-party SIEMs, EDRs, Sigma plugins or GitHub Actions themselves. Report
  those upstream; we will update pins when fixes are available.
- Misconfiguration of a forked deployment environment (for example, disabling environment
  protection or storing secrets as repository variables).

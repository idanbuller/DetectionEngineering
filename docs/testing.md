# Writing and running detection tests

A detection test is a vendor-neutral assertion about a Sigma rule: *this event must match* or
*this look-alike must not*. `detops test` sends the events and the rule to pySigma's matching
engine through the official `sigma match` command. No Splunk, Elastic, Wazuh, Sentinel or
Microsoft tenant is required.

## Test format

Tests live under `tests/` in files named `*.test.yml` and mirror the rule path. Each file names
the rule it exercises (relative to `rules/`) and contains one or more cases.

```yaml
rule: windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml
description: >
  Encoded PowerShell is suspicious when the command line carries an encoded-command switch and
  known base64 prefixes. Normal script invocation must not fire.
cases:
  - name: encoded command with a known base64 prefix
    expect: match
    events:
      - Image: 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        CommandLine: 'powershell.exe -NoProfile -EncodedCommand SQBFAFgA ZQBjAGgAbwAgACIASABpACIA'

  - name: normal script invocation
    expect: no_match
    events:
      - Image: 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        CommandLine: 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\scripts\daily.ps1'
```

| Field | Required | Meaning |
|---|---|---|
| `rule` | yes | Path to the rule, relative to `rules_dir`. Forward slashes are portable. |
| `description` | no | Why this test exists; helpful during review. |
| `cases[].name` | yes | Unique within the file; used in JUnit and failure output. |
| `cases[].expect` | yes | `match` or `no_match`. |
| `cases[].events` | yes | Non-empty list of event mappings. |
| `cases[].match_all` | no | With `expect: match`, require every event in the list to match (default: at least one). |

All the files in `tests/` are validated against the rule set: a test file that references a
missing rule, has no cases, uses an unknown expectation, or has malformed events fails
`detops validate`. `detops validate` also requires each rule to have at least one positive and
one negative case unless those checks are disabled in `detops.yml`.

## What the runner does

For each case, `detops test`:

1. serialises the case's `events` as JSON Lines;
2. runs `sigma match -e - -f jsonl -F jsonl` against **only** the rule in `rule`;
3. passes the rule's `logsource` values as `--product`, `--category` and `--service` so the rule
   is matched against events from the right log source;
4. treats the rule as a match when any event record is returned;
5. compares that result with `expect` (and with `match_all` when set).

Events are JSON objects in the rule's native Sigma field schema. For example, the AWS test uses
`additionalEventData.MFAUsed`, while the Windows tests use `Image` and `CommandLine`. Nested JSON
is flattened by pySigma (`additionalEventData: {MFAUsed: "NO"}` becomes
`additionalEventData.MFAUsed`). The test is therefore about the **logic**, not about SPL, EQL or
KQL syntax and not about your production field names.

The runner intentionally does **not** apply the target pipeline during fixture tests. A pipeline
changes field names for a target (for example `Image` to `process`); applying it here would test a
different contract and would make the test language vendor-specific. Target pipelines are
exercised by `detops compile` and `detops doctor`.

## Good fixtures

- Use one positive case per distinct branch of the rule. The comsvcs rule, for example, has
  alternative detection branches; each deserves a fixture.
- Spend most of your effort on negatives. A detection that never fires is worse than no
  detection, but a detection that fires on normal administration is how teams learn to ignore
  alerts. Add the closest benign look-alikes you can: similar paths, similar command lines, the
  same process with a different parent, the same value with a different setting.
- Test filters explicitly. The Office rule fixture checks PowerShell from Word *and* Explorer;
  the AMSI fixture checks the same registry key set to `DWORD (0x00000001)`; the macOS fixture
  checks the rule's OpenCode exclusion.
- Prefer synthetic, non-sensitive values. Use documentation IP ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`), `example.com`/`example.invalid`, fictional users, and
  clearly fake paths. Never commit customer telemetry, real credentials, internal hostnames or
  analyst identity data.
- Keep event objects small but realistic. Include the fields the rule looks at, plus a few
  naturally occurring neighbours so the fixture does not accidentally imply the rule can only
  see two fields.
- For a new rule derived from an incident, add the observed malicious event shape as a positive
  and the nearest legitimate event as a negative. Keep the incident identifier and sensitive
  values out of the repository.

## Running and filtering

```bash
# Everything
detops test

# One rule path (glob or substring)
detops test --rule 'windows/process_creation/*powershell*'

# One case-name substring
detops test --case 'encoded command'

# Print every case, and produce JUnit for CI
detops test --verbose --junit build/test-results.xml
```

`--json` prints the case results as JSON in addition to the normal summary. A failed test exits
with code 1. A Sigma execution failure is reported as an `error` in JUnit and fails the run.

The normal flow is to run `detops test` directly after editing rules or fixtures:

```bash
detops validate
detops test --verbose
```

Use `--sigma` (or the `DETOPS_SIGMA` environment variable) when the Sigma executable is not on
`PATH`. The executable must be from the primary toolchain that includes `sigma match`; the
compatibility environment for Microsoft conversion does not need to run tests.

## Debugging a failing fixture

Reproduce it outside `detops` by writing the event(s) to a JSONL file and calling Sigma directly:

```bash
sigma match \
  -e event.jsonl \
  --product windows --category process_creation \
  -F jsonl \
  rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml
```

Check the rule's log source in the rule file, then compare the event's field names and casing with
the selection. `detops test --verbose` shows which event record numbers matched. Common causes
are a missing field, an extra negative clause, Windows backslash quoting in YAML, a YAML boolean
mistake (quote `"NO"` and `"YES"`), or a test that is really exercising target-specific field
mapping rather than rule logic.

## Current boundaries

- `detops` 0.1 validates and tests Sigma **detection** rules. Correlation rules (multi-event
  windows, thresholds) are detected and rejected with an explicit validation error. Supporting
  them needs additional matcher and backend work.
- Fixture tests use the matching engine, not a live SIEM. Query semantics can still differ on a
  real backend for a particular index mapping, analyzer, regex dialect or time range. The
  compilation step verifies that translation succeeds; live validation is still required before
  calling a detection proven.
- External Sigma transformations and template variables can execute or fetch things. The CI
  invokes `sigma` without flags that enable external data sources. Do not add flags such as
  `--allow-external-sources` to a workflow that processes untrusted pull requests.

Compiled artifacts are separately exercised against real engines by the self-contained
[Splunk, Elastic/Kibana, Wazuh and Sentinel labs](../examples/live-validation/README.md). Those
labs are stronger than fixture tests but still do not replace tuning against your own production
telemetry. For live verification of deployed detections, see the root README's Splunk tool suite
and the [operating model](operating-model.md).

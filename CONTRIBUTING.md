# Contributing

Thanks for improving detection engineering here. The repository accepts three kinds of change:
Sigma detection content and fixtures, target pipelines/adapters, and improvements to the
`detops` control plane or the older Splunk tools.

## Before you start

- Use a pull request, even for a single rule. The PR gate is the review record.
- Do not include customer telemetry, credentials, internal hostnames, analyst names, incident
  identifiers or other sensitive data in rules, tests, screenshots or commit messages.
- Do not add a vendor-specific query to a Sigma rule. If a target needs different field names or an
  index, change that target's pipeline or config.
- Keep supply-chain changes separate from detection content when practical.

## Add or change a Sigma rule

1. Pick the behaviour and technique. Check whether an up-to-date rule already exists in
   [SigmaHQ](https://github.com/SigmaHQ/sigma) before writing a duplicate. If you adapt one,
   preserve its `author`, `date`, `modified`, `references` and tags.
2. Add the rule under `rules/<platform>/<category>/`. Use a stable UUID `id`; never reuse or
   change an existing ID to "rename" a rule (it is the deployment identity).
3. Add the required metadata:

   - `title` (<= 120 characters) and a substantive `description`;
   - `status` and `level` from the allowed sets;
   - `author`, `date` (and `modified` if you change a curated rule from upstream);
   - at least one ATT&CK technique tag (`attack.tXXXX[.YYY]`);
   - `logsource`, `detection` with a valid `condition`;
   - `references` to public research/telemetry;
   - `falsepositives` describing what looks similar;
   - `license` for imported DRL rules (`Detection Rule License (DRL) 1.1`).

4. Add `tests/<same path>/<rule-stem>.test.yml` with:
   - at least one `expect: match` case covering each distinct branch;
   - several `expect: no_match` cases for the closest benign look-alikes;
   - synthetic values only (documentation IP ranges, `example.invalid`, fictional users).
5. If you added or adapted an upstream rule, add it to [`rules/NOTICE`](rules/NOTICE) and make
   sure the DRL attribution is intact.
6. Run:

   ```bash
   detops validate
   detops test --verbose
   detops compile
   detops coverage
   ```

   All targets must compile unless you add an explicit exclusion with a reason. For a mapping
   change, run `detops doctor` too.

7. Open a PR. Complete the checklist in the PR template and explain the detection rationale,
   false-positive reasoning and any target exclusions.

### Rule review questions

- Does the rule describe behaviour or only an indicator?
- Would an administrator doing their normal job trigger it? Which fixture proves that?
- If a filter excludes a known benign behaviour, is the filter narrow and tested?
- Is the log source truly available, mapped and healthy? A rule on dead data is not coverage.
- Is the rule's lifecycle status consistent with the evidence in this repo?
- Should this be a new rule, or a variation of an existing one? Avoid overlapping rules that
  create alert noise.

## Target and pipeline changes

- A built-in pipeline name comes from an installed pySigma plugin. A local pipeline lives under
  `pipelines/` and is referenced by path in `detops.yml`.
- Field mapping must be reviewed for the actual data model. Do not guess a field name; cite the
  data source schema or a real (sanitised) sample in the PR.
- Index patterns and index/source conditions are environment-specific. Keep starter values
  obvious and document what to change.
- To intentionally leave a rule uncompiled for a target, add:

  ```yaml
  exclude:
    - rule: path/to/rule.yml
      reason: Why this target cannot support the rule yet.
  ```

  Never exclude a rule merely because a conversion currently fails; fix the mapping or make the
  reason explicit and time-bound.

- If you add a new backend to `requirements/`, pin it, run `detops doctor`, compile the full pack
  and leave a note about compatibility. Backends do not all support the same pySigma version.
- Wazuh has no official pySigma backend. Its reviewed field mappings, DNF expansion and negations
  live in `detops/src/detops/wazuh.py`; changes there need unit tests plus a live-lab run against
  the Wazuh manager, not just XML-shape checks.

## `detops` changes

`detops` calls the Sigma CLI for official backends instead of duplicating their conversion logic.
The native Wazuh compiler is the deliberate exception; keep it small, fail-closed and tested
against real `wazuh-logtest`.

```bash
cd detops
python -m pip install -e ".[dev]"
ruff check src tests
ruff format --check src tests
pytest -q
```

Add or update unit tests for new behaviour. The tests deliberately avoid requiring a Sigma binary
by mocking the converter and matcher where appropriate; CI separately runs the real toolchain on
the detection content. New deployment adapters need mocked HTTP tests for success, failure and a
dry-run path that sends no requests.

## Existing Splunk tools

Each tool under its own directory has its own development workflow and compatibility matrix. Run
its tests and lint checks before changing it. See the tool README and the existing workflows under
`.github/workflows/`. Avoid changing public CLI output or exit codes without a
backward-compatibility note.

## Formatting and hygiene

- Keep YAML/JSON/shell ASCII where practical; existing files use UTF-8 and the repository expects
  UTF-8 without BOM.
- Use LF line endings in new files.
- Do not commit `build/`, `.venv*/`, `.testwork/`, `.pytest_cache/`, local `.uv-cache/`, fixture
  results generated by a run, or logs.
- Validate workflow YAML when changing `.github/workflows/` (for example with `actionlint`).

## Pull request checklist

- [ ] The change is focused and has a clear detection, target or tooling rationale.
- [ ] Required metadata and attribution are present.
- [ ] Positive and negative fixtures cover the behaviour, including filters/exclusions.
- [ ] No sensitive data, real credentials or customer telemetry are included.
- [ ] `detops validate`, `detops test` and `detops compile` pass locally (or the equivalent
      existing tool tests pass for non-detection changes).
- [ ] Target exclusions, index placeholders and mapping changes are explained.
- [ ] Documentation is updated when behaviour or workflow configuration changes.
- [ ] Required CI checks are green.

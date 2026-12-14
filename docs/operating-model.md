# Operating model and ideas

The YAML is the easy part. A Detection-as-Code programme works when every change to detection
logic follows the same small loop and the loop produces evidence.

## The content loop

1. **Signal.** An incident, threat report, Atomic Red Team technique, SigmaHQ rule or new data
   source produces a detection idea.
2. **Rule.** Write or adapt the logic in Sigma. Declare the log source and ATT&CK tags. Keep it
   focused on one behaviour.
3. **Fixtures.** Add at least one malicious-looking event and several closest benign look-alikes.
   The negative cases are where domain knowledge is captured.
4. **Map.** If the rule needs a new data source or target, write the pipeline/mapping and update
   `detkit.yml`. Add an explicit exclusion with a reason if a target is not ready.
5. **Prove the loop.** Run `detkit validate`, `detkit test` and `detkit compile`. Let the PR gate
   run the same steps, plus coverage and artifacts.
6. **Deploy.** Merge, tag or manually run the protected deployment workflow. Roll rules out
   disabled, tune them, then enable them.
7. **Validate live.** Run the technique on an authorised canary and confirm the expected
   telemetry and alert. In this repository the Splunk-oriented tools `detval` and `spltest` are
   the starting point; other targets need their own equivalent.
8. **Learn.** Every false positive becomes a new negative fixture. Every missed detection becomes
   a positive fixture. Close the loop before the next tuning cycle.

## Review checklist for a detection PR

- Does the rule describe a behaviour, not just an IOC? Are the log source and ATT&CK tags right?
- Is there at least one positive fixture and several realistic negative fixtures?
- Do the negative fixtures include the closest administrative activity you can think of?
- If a filter was added for a false positive, is there a fixture proving the exclusion? Is the
  exclusion narrow and documented under `falsepositives`?
- Does every enabled target compile? If a rule is excluded, is the reason still true?
- Are the field mappings/indexes in the pipeline appropriate for the environment?
- Does the description explain what is detected and why an analyst should care?
- Is the rule still owned? Who responds when it alerts? (The starter does not yet enforce an
  ownership field; add one to policy or a sidecar registry as your programme matures.)
- Does the change require a live validation or an exception record?

## Lifecycle values

Sigma's `status` field is the content lifecycle, not a guarantee:

| Status | Meaning in this repository |
|---|---|
| `experimental` | Early rule, expected to change; do not treat as production-ready |
| `test` | Has fixtures and a clear technique, still validating field mappings/false positives |
| `stable` | Reviewed, fixture-covered, compiled for the intended targets, in use or ready to enable |
| `deprecated` / `unsupported` | Kept for history or compatibility; do not deploy |

The starter does not enforce a workflow transition, but review should align status with the
evidence. A rule with good fixtures can still be `test` while its target mappings are being
tuned.

## Data sources and mappings

Every rule depends on a log source. Treat source onboarding as a first-class change:

- add the log source to the relevant target pipelines;
- add/adjust fixtures so field semantics are captured (not the whole schema);
- verify target conversion;
- record the source and owner in your inventory (the older `detections/inventory.yml` and
  `detections/mapping.yml` show one way to do this for Splunk).

When a source goes stale, the rule may keep compiling while protecting nothing. The older
`detcov` tool was built for exactly this problem: it combines rule presence with data-source
health and validation results. A vendor-neutral programme should track data-source freshness
per target, not only rule count.

## Metrics worth tracking

Avoid the "number of rules" vanity metric. Useful metrics include:

- percentage of rules with both positive and negative fixtures;
- percentage of rules with a current, explicit target mapping on every intended target;
- number and age of target exclusions;
- number of rules with no live validation in the last quarter;
- data-source freshness/SLO compliance per required source;
- mean time from a new false positive to a new negative fixture;
- PR gate pass rate and time-to-green;
- failed deployments or deployment drift incidents.

`detkit coverage` provides rule-presence and target compile counts. Pair it with `detcov` or a
live validation store when you need proof rather than presence.

## Daily, weekly, monthly, quarterly

| Cadence | Activity |
|---|---|
| Every PR | Policy, fixtures, compile, coverage, artifacts |
| Daily | Full scheduled build; failure issue; SigmaHQ upstream-drift report; data-source and live validation in the environment you own |
| Weekly | Review new/changed SigmaHQ rules and upstream advisories; groom exclusions and false-positive issues |
| Monthly | Run validation against canaries for high-value techniques; review detection ownership and lifecycle; rotate deployment credentials |
| Quarterly | Threat-informed review of ATT&CK coverage gaps; prune stale rules; test rollback and break-glass process |

The daily workflow already automates the deterministic part. The rest is intentionally human and
environment-specific.

## Ideas for the next iteration

These are natural extensions of the current model, roughly in order of value:

1. **Target-specific live tests.** Run a fixture event through an Elastic rule preview or a
   Defender advanced-hunting query, not just through the Sigma matcher. Record the result in the
   manifest next to the compile result.
2. **A canary validation runner.** Wrap `detval`-style validation for Splunk and add equivalent
   runners for Elastic and Microsoft, scheduled behind an approval-protected environment.
3. **Upstream SigmaHQ drift to maintenance PRs.** The daily drift report already compares curated
   rules by ID and date. The next step is to open a maintenance PR automatically when an update
   appears. Keep local fixtures as the acceptance gate.
4. **Ownership and SLA metadata.** Add an organisation extension or sidecar registry with owner,
   tier, review date and escalation channel, then enforce it in policy.
5. **Deployment adapters.** Start with Microsoft Defender custom detections; add prune modes only
   with mandatory approvals and an explicit manifest diff. Prefer proof of "what would be
   deleted" in a dry-run report.
6. **Correlation rules.** Support Sigma correlation rules and their multi-event fixtures; this
   needs careful handling in both the matcher and each backend.
7. **Exception-as-code.** First-class, expiring exceptions with reason, owner and review date,
   compiled into the right vendor object rather than baked into rule filters.
8. **Signed release bundles.** Sign the release artifact and record its hash in deployment
   records; verify it at deploy time.
9. **More pySigma backends.** Add targets only when you can map and test their log sources.
   Some backends are easy to compile to but hard to operate well.

The existing Splunk tool suite covers several of these ideas for Splunk. The next big win is to
apply the same "prove it" standard to the other targets without making the rule language
vendor-specific.

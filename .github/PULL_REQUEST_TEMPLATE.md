## Summary

<!-- What detection, mapping, tooling or workflow changed, and why? -->

## Detection / test checklist

- [ ] The rule is portable Sigma; no vendor query syntax is embedded in `rules/`.
- [ ] Metadata (id, status, level, description, author/date, ATT&CK technique, references,
      falsepositives) is present.
- [ ] At least one `expect: match` case and realistic `expect: no_match` cases were added or
      updated.
- [ ] Filters and exclusions have a negative fixture that proves them.
- [ ] Upstream attribution (`rules/NOTICE`) and license are intact.
- [ ] No customer telemetry, credentials, internal hostnames or analyst data are included.
- [ ] Target exclusions or mapping gaps have an explicit reason in `detops.yml`.

## How it was tested

```text
detops validate
detops test
detops compile
detops coverage
```

<details>
<summary>Optional details</summary>

- Target(s) affected:
- Local validation performed (no execution against production, unless separately approved):
- Live validation plan (canary, technique, expected telemetry) if applicable:
- Rollback plan:

</details>

## Reviewer notes

<!-- Anything the reviewer should scrutinise: false-positive reasoning, lifecycle status, mapping
assumptions, schedule/index changes. -->

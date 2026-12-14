---
name: False positive / detection tuning
about: A detection fires on benign activity or needs a fixture that captures a look-alike
title: "[FP] "
labels: ["false-positive", "detection"]
assignees: []
---

## Rule

- Rule ID or file:
- Deployed target(s): Splunk / Elastic / Microsoft Defender / other:

## What fired

<!-- Describe the benign behaviour. Do not paste customer data, secrets or personal data.
Sanitise hostnames, users and paths or use a synthetic example. -->

## Why it is benign

<!-- Business context, expected administrator workflow, software vendor, etc. -->

## Suggested tuning

- [ ] Add a negative fixture to `tests/` using a synthetic event
- [ ] Narrow an existing filter (and add a positive fixture proving the malicious case still fires)
- [ ] Remove a process/user from a broad selection
- [ ] Needs a field mapping or data-source fix
- [ ] Needs an explicit target exclusion or exception

## Evidence

<!-- A sanitised event in the detection's native Sigma field schema is ideal. -->

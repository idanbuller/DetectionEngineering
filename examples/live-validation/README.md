# Live validation with disposable Splunk

This example proves that the compiled Splunk queries actually fire in Splunk, not just in the
Sigma matching engine. It is a local/disposable-lab example: it creates an index, sends the
fixture events over HEC, and runs each compiled query against that rule's fixture events.

It does **not** deploy saved searches. Use `detops deploy splunk` for deployment and
`detops health --live` for ongoing detection health.

## Start a disposable Splunk

Docker is assumed. Use the current Splunk image and an isolated name/ports so you do not touch
other lab instances:

```bash
docker run -d --name detops-splunk-live \
  -p 127.0.0.1:18001:8000 \
  -p 127.0.0.1:18089:8089 \
  -p 127.0.0.1:18088:8088 \
  -e SPLUNK_START_ARGS=--accept-license \
  -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  -e SPLUNK_ROLE=splunk_standalone \
  -e SPLUNK_PASSWORD='choose-a-strong-password' \
  splunk/splunk:latest
```

Wait until the container reports healthy (the first start took about 80 seconds here):

```bash
docker ps --filter name=detops-splunk-live
```

The image creates an enabled HEC input named `splunk_hec_token` and an admin account. The
harness can discover the active HEC token through the management API using your admin token or
credentials, so you do not need to copy it manually. HEC on this image is HTTPS on port 8088.
Create a management API token if you want to exercise the same token path used by CI:

```bash
curl -k -u admin:'choose-a-strong-password' \
  -X POST 'https://127.0.0.1:18089/services/authorization/tokens?output_mode=json' \
  -d name=admin -d audience=detops-live-validation
```

The response contains the token in `entry[0].content.token`.

## Run the harness

Install `detops` and its dependencies (from the repository root), then compile:

```bash
python -m pip install -e ./detops
detops compile
```

Set the environment (use a token **or** username/password for the management API):

```bash
export SPLUNK_URL="https://127.0.0.1:18089"
export SPLUNK_TOKEN="<management-api-token>"       # or SPLUNK_USERNAME=admin, SPLUNK_PASSWORD=...
export SPLUNK_HEC_URL="https://127.0.0.1:18088"
export SPLUNK_INSECURE=true                        # local self-signed certificate
# SPLUNK_HEC_TOKEN is optional; the harness discovers the enabled HEC token through SPLUNK_URL.
```

Then run:

```bash
python examples/live-validation/run_splunk.py --create-index --timeout 180
```

The harness:

1. loads the curated rules, fixtures, health sources and Splunk field-mapping pipeline;
2. translates fixture events into the Splunk field names the compiled queries expect, adds the
   source/event-code metadata and test metadata, and sends them to HEC;
3. waits until all events for this run are searchable;
4. runs each compiled Splunk query, restricted to that rule's fixtures, and checks every positive
   and negative case;
5. exits 1 if any query fails or misses its fixture expectations.

The event data includes `detops_test_id`, `detops_run`, `detops_rule`, `detops_source`,
`detops_case` and fixture source fields. Those extra fields are ignored by the detection queries.
The HEC `time` is slightly in the past so health checks see fresh data without future timestamps.

## Run health and deployment against the same instance

Live health uses the management API and the per-source filters in `health/sources.yml`:

```bash
detops health --live --target splunk
```

Deployment uses `SPLUNK_TOKEN` when set, or `SPLUNK_USERNAME`/`SPLUNK_PASSWORD` for a local/lab
instance. It writes saved searches to the app/owner namespace you choose:

```bash
export SPLUNK_APP=search
export SPLUNK_OWNER=nobody
# either SPLUNK_TOKEN=... or SPLUNK_USERNAME=admin + SPLUNK_PASSWORD=...
detops deploy splunk --dry-run
detops deploy splunk
detops deploy splunk        # second run should update all and create none
```

The starter target has `enabled: false`, so deployed saved searches are created disabled. Set
`enabled: true` in `detops.yml` only after you have reviewed them in the lab.

## Result recorded on 2026-12-14

Against Splunk Enterprise 10.6.2.5 in a disposable container on localhost:

- `run_splunk.py`: **8/8 compiled Splunk rules passed**, with **27/27 fixture events indexed**;
- `detops health --live --target splunk`: **46 checks, 40 pass, 0 fail, 6 informational** (the
  informational results were the intentionally disabled target and first-run volume baselines);
- `detops deploy splunk`: first run created 8 saved searches; the second run updated 8 and created
  none;
- the live run exposed a real bug in the Splunk update path (sending `name` to the item endpoint
  caused HTTP 409); it was fixed and covered by a unit test.

The GitHub-hosted run on the same date
([run 49393636064](https://github.com/idanbuller/DetectionEngineering/actions/runs/49393636064))
repeated the result: 27/27 fixtures indexed, 8/8 queries passed, 46 checks with 40 pass and 6
informational, and 8 created followed by 8 updated.

This local flow is automated as a weekly/manual GitHub workflow,
[`.github/workflows/detection-live-splunk.yml`](../../.github/workflows/detection-live-splunk.yml).
It starts a disposable Splunk on the runner with a generated password, runs the harness, live
health, and create/update deployment checks using the generated lab credentials, uploads the
evidence, and removes the container. It needs no repository secrets.

The Elastic adapter has not been live-tested against a real Kibana in this repository; its health
and import paths are unit-tested with mocked HTTP and dry-run validated. See
[`docs/health.md`](../../docs/health.md).

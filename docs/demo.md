# Demo

There is no screen recording. The analyst view committed in this repository is `analyst-ui/report.html`, generated from the measurement run.

## Path

1. `generate_labeled(3000)` builds `siem-v1-seed-17`.
2. Ingest validates, overwrites the asset id from the catalog, deduplicates, evaluates the YAML-backed rules, and updates the postings index.
3. The first finding is the spray at `SYN-EVT-000400` through `SYN-EVT-000404`.
4. The case book opens `SYN-INC-0001`, assigns `SYN-ANALYST-1`, adds the note `Evidence copied from the finding.`, and sets status `investigating`.
5. `compare` scores the Isolation Forest on the held-out slice and records `rules` as the served detector.
6. Separate load batches of 2000, 10000, and 30000 events measure throughput without fitting the model.

## Interactive page

`analyst-ui/walkthrough.html` is served at `/walkthrough` when the API process is started from this repository. The buttons ingest the five-event spray, read findings, open an incident, assign `SYN-ANALYST-1`, add a note, and move the status through `investigating` and `contained` to `closed`. Evidence event ids come from the finding.

`python -m siem_lab.walkthrough` prints that path as JSON. It does not listen and it does not start Kafka, Flink, or OpenSearch.

## Stop

`python -m siem_lab gates` prints `deployment: NO-GO`. The integration job is the only path that starts the Compose external profile. On `1ccada9` the GitHub-hosted runner ran that job. This workstation did not. Do not treat the benchmark rates as a cluster result.

# Demo

There is no screen recording. The analyst view committed in this repository is `analyst-ui/report.html`, generated from the measurement run.

## Path

1. `generate_labeled(3000)` builds `siem-v1-seed-17`.
2. Ingest validates, overwrites the asset id from the catalog, deduplicates, evaluates the YAML-backed rules, and updates the postings index.
3. The first finding is the spray at `SYN-EVT-000400` through `SYN-EVT-000404`.
4. The case book opens `SYN-INC-0001`, assigns `SYN-ANALYST-1`, adds the note `Evidence copied from the finding.`, and sets status `investigating`.
5. `compare` scores the Isolation Forest on the held-out slice and records `rules` as the served detector.
6. Separate load batches of 2000, 10000, and 30000 events measure throughput without fitting the model.

## Stop

`python -m siem_lab gates` prints `deployment: NO-GO`. Do not start the Compose profiles. Do not treat the benchmark rates as a cluster result.

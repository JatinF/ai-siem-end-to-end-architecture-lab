# Architecture

The executed path is one Python process.

Synthetic events are appended to an in-process log after schema validation and catalog enrichment. Duplicate event ids are counted and dropped. Invalid events are dead-lettered. A rule engine keeps failure windows, source windows, and dedupe keys, and it can restore those from a checkpoint. A postings index answers user, device, address, and time-range lookups for one tenant. A case book turns findings into alerts, assets, and incidents. The Isolation Forest comparison is a batch over the labeled stream. It does not run inside the throughput loop.

```mermaid
flowchart LR
  synth[Synthetic events]
  ingest[In-process log]
  rulesNode[Rule engine]
  forest[Isolation Forest batch]
  postings[Postings index]
  cases[Case book]
  page[Analyst report]
  synth --> ingest
  ingest --> rulesNode
  ingest --> postings
  rulesNode --> cases
  forest --> cases
  cases --> page
```

## What was not started

| Concern | Stand-in | Status |
| --- | --- | --- |
| Kafka | `EventLog` append, replay, and event-id dedupe | not started on this workstation; runner job recorded in the README |
| Flink | `RuleEngine` checkpoint of offset, windows, and dedupe keys | not started on this workstation; runner job recorded in the README |
| OpenSearch | tenant-scoped postings index | not started on this workstation; runner job recorded in the README |
| MinIO and Parquet | none | not-run |
| PostgreSQL | in-memory case book; SQL is applied only by the integration job | not started on this workstation; runner job recorded in the README |
| Grafana and Prometheus | dashboard `loaded: false`; client registry only | not started on this workstation; runner loaded a copy |
| MLflow | metrics in `benchmarks/latest.json` | not-run |
| React | `analyst-ui/report.html` | build not-run |
| Kubernetes | Helm values `applied: false` | not-run |

The OpenSearch index template and the Grafana dashboard are parsed by tests and are not applied by the default process. Gates refuse to open a socket. A remote URL is classified as `remote-blocked` and is not printed.

`.github/workflows/ci.yml` job `integration` starts Kafka, Flink, OpenSearch, PostgreSQL, Prometheus, and Grafana on a GitHub-hosted runner. This workstation has no Docker engine and no JDK. Those processes were not started here. On `1ccada9`, Actions `ci` 43673280877 check `integration` 132687810770 passed 5 tests in 31.62 seconds, and its annotation body was `[]`. MinIO was not started. No cluster rate was measured. The rows above stay not started on this workstation.

## Boundaries

Hot retention in this lab is the process memory of the log and the postings maps. The design arithmetic in the benchmark file divides a decimal petabyte by the measured encoded bytes per event. That figure is not a capacity test.

Detection ownership stops at the finding. The case book owns alerts, suppression, assignment, status, notes, and the audit trail. An incident copies evidence event ids from findings. The caller cannot submit a different evidence list.

Search can be marked down. Incident commands keep working because they read the case book. The index can be rebuilt from the log.

Measured rates, the served detector, and the hardware block live only in `benchmarks/latest.json`.

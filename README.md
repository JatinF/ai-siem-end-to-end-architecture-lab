# Simulated AI SIEM lab

An in-process security pipeline for synthetic events. It shows how ingest, detection, and analyst workflow would be split, and it records what this machine actually did.

This is not a production system. It is not a SentinelOne product, and it is not affiliated with SentinelOne. The community AI SIEM repository was used as a reference for the kinds of content a SIEM publishes. None of its detection content is copied here.

Notice: `SYNTHETIC_SIEM_NOT_A_PRODUCTION_SYSTEM`. Dataset: `siem-v1-seed-17`. Deployment: NO-GO. Price: none. Tokens: 0. A hosted model was not called.

On this workstation, Kafka, Flink, OpenSearch, MinIO, PostgreSQL, Grafana, Prometheus, MLflow, Kubernetes, and a React build were not started. Docker is not installed on the authoring machine. The image build, when it is green, is the GitHub Actions `docker-build` job. The `integration` job on a GitHub-hosted runner started Kafka, Flink, OpenSearch, PostgreSQL, Prometheus, and Grafana. MinIO was not part of that job. No cluster throughput was measured. The rates below are the in-process stand-in.

![In-process pipeline](docs/architecture.svg)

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

## Measured result

`benchmarks/latest.json` is the record. It was written by `python -m siem_lab.bench` in the same run as the hardware read below. Re-running that command replaces the file. Do not treat the rates as Kafka, Flink, or OpenSearch throughput.

Hardware for this run: 11th Gen Intel(R) Core(TM) i7-1185G7 @ 3.00GHz, 4 cores, 8 logical processors, free physical memory 8045068 KB of 32916868 KB, Windows, Python 3.12.10.

Served detector: `rules`. The frozen rule is in `src/siem_lab/decision.py` and was not edited after these scores. The Isolation Forest score is a `decision_function` value, not a probability. Higher is more normal. A test row is flagged when its score is at or below the 5th percentile of the training scores. That threshold was `-0.08737436434831669`.

The chronological cut is 70 percent. Train rows: 2100. Test rows: 900. Test attacks: 14.

| Detector | Precision | Recall | False-positive rate | TP | FP | FN | TN |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rules | 0.5833333333333334 | 0.5 | 0.0056433408577878106 | 7 | 5 | 7 | 881 |
| Isolation Forest | 0.017948717948717947 | 1.0 | 0.8645598194130926 | 14 | 766 | 0 | 120 |

The model flagged 780 of 900 test rows. Its recall clears the bar and its precision and false-positive rate do not. The served detector stays `rules`. The percentile was not lowered after seeing the recall of 1.0.

The rule misses are the ones the generator was built to expose. A spray finding cites the accounts in the window at the moment the threshold is crossed, which is 5, so the later events in an 8-account spray are not evidence. A 4-account spray never reaches the threshold. On the test slice that is 3 uncited spray events plus 4 subtle events, which is the measured 7 false negatives. The 5 false positives are the benign NAT burst that uses 6 accounts from one address. Privilege changes and the suspicious-login success are the other true positives. Details are in [docs/architecture-decisions/002-rules-versus-ml.md](docs/architecture-decisions/002-rules-versus-ml.md).

The labeled demo ingested 3000 events, published 8 findings and 8 alerts, and opened `SYN-INC-0001` in status `investigating`. Its evidence ids are `SYN-EVT-000400` through `SYN-EVT-000404`, copied from the finding. The static page is [analyst-ui/report.html](analyst-ui/report.html). React was not built.

### Throughput

Each batch is validate, enrich, deduplicate, rules, and index. Model fitting is outside the loop (`includes_model_fit` is false). The load events are labeled benign and are not a precision set. Findings on these batches were 0.

| Events | Elapsed seconds | Achieved events/second | 100 | 1,000 | 5,000 |
| ---: | ---: | ---: | --- | --- | --- |
| 2000 | 0.04111270001158118 | 48646.76850308087 | sustained | sustained | sustained |
| 10000 | 0.08937020000303164 | 111894.12130285909 | sustained | sustained | sustained |
| 30000 | 0.3081862999824807 | 97343.71710132927 | sustained | sustained | sustained |

Saturation sentence from the file:

`2000 events: sustained 100, 1000, 5000; missed none; 10000 events: sustained 100, 1000, 5000; missed none; 30000 events: sustained 100, 1000, 5000; missed none`

The 5,000 events/second target was sustained on all three batches. The 30,000-event batch was slower than the 10,000-event batch and still above the target. This run did not find a batch that missed 5,000 events/second.

### Queries and cardinality

The index is an in-process postings map. OpenSearch was not queried. On the 30,000-event load, `random.Random(17)` timed 200 keyed lookups and 50 time-range lookups.

| Lookup | Calls | Min seconds | p50 | p95 | Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| Keyed user, device, or address | 200 | 1.3999815564602613e-06 | 2.700020559132099e-06 | 5.600013537332416e-06 | 1.4999997802078724e-05 |
| Time range | 50 | 8.90000956133008e-06 | 0.00037799999699927866 | 0.0008166999905370176 | 0.0012150999973528087 |

Cardinality of that load: 15543 users, 4989 devices, 29854 source addresses.

Encoded JSON for those 30,000 events is 10127443 bytes, which is 337.58143333333334 bytes per event. Dividing a decimal petabyte (`10**15`) by that figure gives 2962248220009.73 events. That is design arithmetic, not a load test. `petabyte` in the gates report is `not-run`.

## Validation study

`benchmarks/selection-seed-29.json` is a separate protocol from `benchmarks/latest.json`. `decision.py` was not edited. The seed-17 test slice was not used to choose a candidate. The grid and the accept rule are in `src/siem_lab/selection.py`.

The draw is `generate_labeled(3000, seed=29)`. The cut is chronological: 1800 train, 600 validation, 600 test. Scenario indexes are the same template as seed 17, so the later spray sits in validation and the later benign NAT burst sits in the test slice.

On validation, rules scored precision 1.0, recall 0.625, false-positive rate 0.0. `forest-p5-burst` scored precision 1.0, recall 1.0, false-positive rate 0.0, threshold -0.10562173344418824. It was the selected candidate. Burst features are the original five plus `failure` and `src_prior_count`.

That candidate's held-out test scored precision 0.35714285714285715, recall 0.8333333333333334, false-positive rate 0.015151515151515152, with 5 true positives, 9 false positives, 1 false negative, and 585 true negatives. Rules on the same test slice scored precision 0.2857142857142857, recall 0.3333333333333333, false-positive rate 0.008417508417508417. The production bar is validation and test precision at least 0.9, recall at least 0.5, and false-positive rate at most 0.01. Validation met it. The test missed precision and false-positive rate. `production_alerting_threshold_acceptable` is false. The candidate was not replaced. The published served detector remains `rules`.

## Analyst walkthrough

`analyst-ui/walkthrough.html` posts a five-event spray through the API, then opens, assigns, notes, and closes an incident. `python -m siem_lab.walkthrough` runs the same path in process. The static report is unchanged. This page does not start Kafka, Flink, or OpenSearch.

## Integration job

`.github/workflows/ci.yml` has an `integration` job that starts Kafka, Flink, OpenSearch, PostgreSQL, Prometheus, and Grafana, submits `stream-processing/flink-job`, and runs `tests/integration`. This workstation has no Docker engine and no JDK, so those processes were not started here. On `1ccada9`, that job passed 5 tests in 31.62 seconds. The checks were Kafka replay, a Flink savepoint restore of the spray window, a tenant-scoped OpenSearch query, a PostgreSQL case book across two connections, and a Prometheus scrape plus a Grafana dashboard load. The committed dashboard file still has `"loaded": false`. The in-process case book still does not open a database connection. MinIO was not started. No ingestion rate, lag, or latency number from Prometheus was written down, because the test only required the series to be present.

## Reproduce

Python 3.12.10. From this directory:

```text
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\ruff.exe check src tests scripts
.\.venv\Scripts\mypy.exe
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m siem_lab.bench
.\.venv\Scripts\python.exe -m siem_lab.walkthrough
.\.venv\Scripts\python.exe -m siem_lab gates
```

The last local test run was 62 passed and 5 skipped. The skips are `tests/integration`, because Kafka, Flink, and OpenSearch were not started. There was one Starlette deprecation warning about `httpx` and `httpx2`. `httpx` stays at 0.28.1. Coverage was 95.67 percent. Ruff was clean. Mypy was clean on 24 source files. The measurement command printed no estimator warning.

On `bbcb472`, Actions `ci` 43668949376 (`test` 132674473853, `docker-build` 132674474006) and `security` 43668949359 (`scan` 132674473854) succeeded. Annotation bodies for those three checks were `[]`. Docker image proof is that `docker-build` job. Local Docker was not run.

On `1ccada9`, Actions `ci` 43673280877 (`test` 132687810504, `docker-build` 132687810711, `integration` 132687810770) and `security` 43673280881 (`scan` 132687810376) succeeded. Annotation bodies for those four checks were `[]`. That `integration` check is the runner proof for Kafka, Flink, OpenSearch, PostgreSQL, Prometheus, and Grafana. An earlier integration run on `c43447b` also passed 5 tests, and its integration check carried two `setup-java` v4 warnings, so that run is not the clean record.

`gates` prints the not-run table and does not open a socket. An empty integration URL is `not-run`. A localhost URL is `local-configured`. Any other URL is `remote-blocked`, and the URL is not echoed.

Lab tokens, all synthetic: `lab-analyst` and `lab-admin` on `SYN-TENANT-LANTERN`, `lab-other` on `SYN-TENANT-OTHER`. A caller cannot read another tenant's incident. An analyst who tries to suppress a rule receives 403. An admin can suppress. Suppression skips new alerts, keeps the finding, and writes an audit row.

## Acceptance

- [x] End-to-end path from synthetic events to incident `SYN-INC-0001`
- [x] In-process log replay and duplicate-event tests. Kafka replay on the hosted runner is the integration job recorded above.
- [x] In-process checkpoint restore. The hosted runner also restored a Flink savepoint in that job.
- [x] In-process high-cardinality query timings. Those timings are not an OpenSearch rate. The hosted runner ran a separate tenant-scoped OpenSearch query in that job.
- [x] Rule precision, recall, and false-positive rate on the labeled stream
- [x] Isolation Forest compared with the frozen rule
- [x] Seed-29 validation study. The production alerting threshold is not acceptable. The served detector stays `rules`.
- [x] API, finding-contract, and interactive walkthrough tests
- [x] Prometheus and Grafana on the GitHub-hosted runner, in `ci` 43673280877 check `integration` 132687810770. The test scraped ingestion, lag, detection latency, query latency, and recovery series, and loaded a dashboard copy. `observability/grafana/dashboard.json` in git still has `"loaded": false`. This workstation did not start either server.
- [x] Architecture decision records, including the validation protocol
- [x] Setup, limitations, and the architecture drawing in this file
- [x] Docker Compose external profile on the GitHub-hosted runner for that same integration check. Kafka, Flink, OpenSearch, PostgreSQL, Prometheus, and Grafana started there. MinIO did not. This workstation did not run Docker. Every service stays on a profile, so `docker compose up` with no profile still starts nothing.

## Layout

`src/siem_lab` is the executed code. `detection/rules` holds the YAML thresholds 5 and 3, which match the engine and the Flink spray job. `schemas/security_event.json` is the event contract. `search/index-templates/security-events.json` has `"applied": false`. `infrastructure/postgres/schema.sql` is applied only by the integration job. The in-process case book does not open a connection. `infrastructure/helm/values.yaml` has `applied: false`. `stream-processing/flink-job` is the checkpointed spray job. A job manager was not started on this workstation.

## Limitations

The default log is one process and one partition. The search index assumes appends are in time order and is rebuilt from the log. Finding ids are not stable across a checkpoint rewind; evidence event ids are the contract. Window features are computed at detection time from prior outcomes, not stored on the event, and the label is not a feature. There is no parquet writer, no object-storage upload, and no multi-tenant cluster. `analyst-ui/report.html` is the static measurement page. `analyst-ui/walkthrough.html` drives the in-process API. Asset rows in the PostgreSQL book stay in process memory.

Further reading: [docs/architecture.md](docs/architecture.md), [docs/threat-model.md](docs/threat-model.md), [docs/demo.md](docs/demo.md), [docs/ai-sdlc.md](docs/ai-sdlc.md), and [docs/runbooks/replay.md](docs/runbooks/replay.md).

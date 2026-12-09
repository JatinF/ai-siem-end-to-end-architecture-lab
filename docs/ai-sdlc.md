# How this repository was written

This repository was written in a Grok Build session by Jatinder Singh. It was not written in Claude Code.

The executed checks were local: ruff, mypy, pytest, and `python -m siem_lab.bench` on Python 3.12.10. The benchmark file includes the hardware read from that same run. No hosted model was called. Tokens are 0. Price is none.

Kafka, Flink, OpenSearch, MinIO, PostgreSQL, Grafana, Prometheus, MLflow, Kubernetes, Docker, and a React toolchain were not run locally. The GitHub-hosted `integration` job on `1ccada9` is recorded in the README. The decision constants in `src/siem_lab/decision.py` were not changed after the scores were known.

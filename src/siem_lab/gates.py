"""Readiness table. This module does not open a socket."""

from __future__ import annotations

import os

_ENV = (
    ("KAFKA_BOOTSTRAP", "kafka"),
    ("FLINK_REST", "flink"),
    ("OPENSEARCH_URL", "opensearch"),
    ("MINIO_URL", "minio"),
    ("DATABASE_URL", "postgres"),
    ("GRAFANA_URL", "grafana"),
    ("PROMETHEUS_URL", "prometheus_server"),
)


def report() -> dict[str, str]:
    body = {name: _status(os.environ.get(env, "")) for env, name in _ENV}
    body["kubernetes"] = "not-run"
    body["docker_local"] = "not-run"
    body["petabyte"] = "not-run"
    body["hosted_llm"] = "not-run"
    body["mlflow"] = "not-run"
    body["react_build"] = "not-run"
    body["deployment"] = "NO-GO"
    body["price"] = "none"
    body["tokens"] = "0"
    return body


def _status(value: str) -> str:
    if value == "":
        return "not-run"
    lowered = value.lower()
    if "localhost" in lowered or "127.0.0.1" in lowered:
        return "local-configured"
    return "remote-blocked"

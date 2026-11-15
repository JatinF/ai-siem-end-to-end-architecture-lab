import json
import socket

import pytest

from siem_lab.__main__ import main
from siem_lab.gates import report

ENV_KEYS = (
    "KAFKA_BOOTSTRAP",
    "FLINK_REST",
    "OPENSEARCH_URL",
    "MINIO_URL",
    "DATABASE_URL",
    "GRAFANA_URL",
    "PROMETHEUS_URL",
)


def test_empty_env_is_not_run(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    body = report()
    assert body["kafka"] == "not-run"
    assert body["flink"] == "not-run"
    assert body["opensearch"] == "not-run"
    assert body["kubernetes"] == "not-run"
    assert body["docker_local"] == "not-run"
    assert body["petabyte"] == "not-run"
    assert body["hosted_llm"] == "not-run"
    assert body["mlflow"] == "not-run"
    assert body["react_build"] == "not-run"
    assert body["deployment"] == "NO-GO"
    assert body["price"] == "none"
    assert body["tokens"] == "0"


def test_localhost_is_configured_and_remote_is_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENSEARCH_URL", "http://127.0.0.1:9200")
    monkeypatch.setenv("DATABASE_URL", "https://hidden.example.invalid/db")
    body = report()
    assert body["opensearch"] == "local-configured"
    assert body["postgres"] == "remote-blocked"
    rendered = json.dumps(body)
    assert "hidden.example" not in rendered
    assert "127.0.0.1" not in rendered


def test_gates_do_not_open_a_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("socket opened")

    monkeypatch.setattr(socket, "socket", boom)
    report()
    assert main(["gates"]) == 0
    assert main(["listen"]) == 2

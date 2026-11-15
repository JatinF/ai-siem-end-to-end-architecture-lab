"""Kafka, Flink, OpenSearch, PostgreSQL, Prometheus, and Grafana.

Skipped unless SIEM_INTEGRATION=1. The integration workflow starts the services.
This module does not start them.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
import uvicorn
from tests.factory import make_event

from siem_lab.api import create_app
from siem_lab.lab import Lab
from siem_lab.models import Finding
from siem_lab.postgres_cases import PostgresCaseBook, apply_schema

pytestmark = pytest.mark.skipif(
    os.environ.get("SIEM_INTEGRATION") != "1",
    reason="Kafka, Flink, and OpenSearch are not started",
)

ROOT = Path(__file__).resolve().parents[2]
BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "localhost:9094")
FLINK = os.environ.get("FLINK_REST", "http://localhost:8081").rstrip("/")
OPENSEARCH = os.environ.get("OPENSEARCH_URL", "http://localhost:9200").rstrip("/")
DATABASE = os.environ.get("DATABASE_URL", "postgresql://siem:siem@localhost:5432/siem")
GRAFANA = os.environ.get("GRAFANA_URL", "http://localhost:3000").rstrip("/")
PROMETHEUS = os.environ.get("PROMETHEUS_URL", "http://localhost:9090").rstrip("/")
SAVEPOINT_DIR = "file:///opt/flink/storage/savepoints"
ANALYST = {"authorization": "Bearer lab-analyst"}


def test_kafka_replay_keeps_the_log_and_the_committed_group() -> None:
    _wait_tcp("127.0.0.1", 9094, 180)
    topic = "siem.replay"
    _produce(topic, [{"event_id": f"SYN-EVT-REPLAY-{index}"} for index in range(3)])
    first = _collect(topic, "replay-committed", lambda rows: len(rows) >= 3, 60)
    assert len(first) == 3
    assert _collect(topic, "replay-committed", lambda rows: len(rows) >= 1, 8) == []
    replayed = _collect(topic, "replay-from-start", lambda rows: len(rows) >= 3, 60)
    assert [row["event_id"] for row in replayed] == [
        "SYN-EVT-REPLAY-0",
        "SYN-EVT-REPLAY-1",
        "SYN-EVT-REPLAY-2",
    ]
    _produce(topic, [{"event_id": "SYN-EVT-REPLAY-3"}])
    tail = _collect(topic, "replay-committed", lambda rows: len(rows) >= 1, 60)
    assert [row["event_id"] for row in tail] == ["SYN-EVT-REPLAY-3"]


def test_flink_checkpoint_restores_the_spray_window_and_search_finds_it() -> None:
    _wait_http(f"{FLINK}/overview", 180)
    _wait_tcp("127.0.0.1", 9094, 30)
    jar_id = _upload_jar()
    args = ["kafka:19092", "siem.events", "siem.findings", "siem.progress", "siem-spray"]
    job_id = _run_jar(jar_id, args, None)
    _wait_job(job_id, "RUNNING", 120)
    _produce("siem.events", [_spray(index) for index in range(4)])
    progress = _collect(
        "siem.progress",
        "it-progress",
        lambda rows: any(row.get("distinct_users") == 4 for row in rows),
        90,
    )
    assert any(row.get("distinct_users") == 4 and row.get("emitted") is False for row in progress)
    assert _collect("siem.findings", "it-findings-before", lambda _rows: False, 8) == []
    _wait_checkpoint(job_id, 90)
    location = _savepoint(job_id)
    _wait_job_one_of(job_id, {"CANCELED", "FINISHED"}, 120)
    restored = _run_jar(jar_id, args, location)
    _wait_job(restored, "RUNNING", 120)
    _produce("siem.events", [_spray(4)])
    findings = _collect(
        "siem.findings",
        "it-findings",
        lambda rows: any(row.get("distinct_users") == 5 for row in rows),
        90,
    )
    finding = next(row for row in findings if row.get("distinct_users") == 5)
    assert finding["rule_id"] == "password_spray"
    assert finding["tenant_id"] == "SYN-TENANT-LANTERN"
    assert len(finding["evidence_event_ids"]) == 5
    _wait_http(f"{OPENSEARCH}/_cluster/health", 180)
    _index_finding(finding)
    found = _search(finding["tenant_id"])
    assert found == 1
    assert _search("SYN-TENANT-OTHER") == 0


def test_opensearch_time_range_is_tenant_scoped() -> None:
    _wait_http(f"{OPENSEARCH}/_cluster/health", 180)
    index = "security-events-it"
    httpx.delete(f"{OPENSEARCH}/{index}", timeout=30)
    created = httpx.put(
        f"{OPENSEARCH}/{index}",
        json={
            "mappings": {
                "properties": {
                    "tenant_id": {"type": "keyword"},
                    "src_ip": {"type": "keyword"},
                    "epoch": {"type": "long"},
                    "event_id": {"type": "keyword"},
                }
            }
        },
        timeout=30,
    )
    assert created.status_code in {200, 201}
    document = {
        "event_id": "SYN-EVT-SEARCH-1",
        "tenant_id": "SYN-TENANT-LANTERN",
        "src_ip": "10.9.8.1",
        "epoch": 1767225600,
    }
    stored = httpx.put(
        f"{OPENSEARCH}/{index}/_doc/SYN-EVT-SEARCH-1",
        json=document,
        params={"refresh": "true"},
        timeout=30,
    )
    assert stored.status_code in {200, 201}
    body = {
        "query": {
            "bool": {
                "filter": [
                    {"term": {"tenant_id": "SYN-TENANT-LANTERN"}},
                    {"term": {"src_ip": "10.9.8.1"}},
                    {"range": {"epoch": {"gte": 1767225600, "lte": 1767225600}}},
                ]
            }
        }
    }
    hits = httpx.post(f"{OPENSEARCH}/{index}/_search", json=body, timeout=30).json()
    assert hits["hits"]["total"]["value"] == 1
    other = {
        "query": {"bool": {"filter": [{"term": {"tenant_id": "SYN-TENANT-OTHER"}}]}}
    }
    hidden = httpx.post(f"{OPENSEARCH}/{index}/_search", json=other, timeout=30).json()
    assert hidden["hits"]["total"]["value"] == 0


def test_postgres_keeps_incident_ownership_status_and_audit() -> None:
    _wait_tcp("127.0.0.1", 5432, 180)
    import psycopg

    schema = (ROOT / "infrastructure" / "postgres" / "schema.sql").read_text(encoding="utf-8")
    with psycopg.connect(DATABASE) as first_conn:
        apply_schema(first_conn, schema)
        first = PostgresCaseBook(first_conn)
        finding = Finding(
            finding_id="SYN-FIND-STACK-1",
            tenant_id="SYN-TENANT-LANTERN",
            detector="rules",
            rule_id="password_spray",
            evidence_event_ids=("SYN-EVT-STACK-1",),
            start="2026-01-02T03:00:00Z",
            end="2026-01-02T03:00:00Z",
            end_offset=1,
            summary="Stack finding.",
            score=None,
            score_kind="rule",
        )
        assert first.publish(finding, []) == "alert"
        incident = first.open_incident(
            "SYN-TENANT-LANTERN",
            [finding.finding_id],
            None,
            "analyst",
        )
        first.assign("SYN-TENANT-LANTERN", incident.incident_id, "SYN-ANALYST-1", "analyst")
        first.add_note(
            "SYN-TENANT-LANTERN",
            incident.incident_id,
            "Evidence copied from the finding.",
            "analyst",
        )
        first.set_status("SYN-TENANT-LANTERN", incident.incident_id, "investigating", "analyst")
        first.set_status("SYN-TENANT-LANTERN", incident.incident_id, "closed", "analyst")
        incident_id = incident.incident_id
    with psycopg.connect(DATABASE) as second_conn:
        second = PostgresCaseBook(second_conn)
        restored = second.incidents[incident_id]
        assert restored.status == "closed"
        assert restored.assignee == "SYN-ANALYST-1"
        assert restored.evidence_event_ids == ("SYN-EVT-STACK-1",)
        assert restored.notes[0]["text"] == "Evidence copied from the finding."
        actions = [row["action"] for row in second.audit_for("SYN-TENANT-LANTERN")]
        assert "assigned" in actions
        assert "status_changed" in actions
        assert "note_added" in actions


def test_prometheus_scrapes_lab_metrics_and_grafana_loads_the_dashboard() -> None:
    lab = Lab()
    lab.ingest([make_event(1)])
    lab.checkpoint()
    lab.ingest(
        [
            make_event(
                2,
                action="privilege_change",
                outcome="success",
                label="attack",
                category="endpoint",
            )
        ]
    )
    lab.recover()
    app = create_app(lab)
    config = uvicorn.Config(app, host="0.0.0.0", port=9095, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        _wait_http("http://127.0.0.1:9095/healthz", 30)
        searched = httpx.get(
            "http://127.0.0.1:9095/api/v1/events",
            headers=ANALYST,
            params={"src_ip": "10.1.0.1"},
            timeout=10,
        )
        assert searched.status_code == 200
        _wait_http(f"{PROMETHEUS}/-/ready", 180)
        _wait_metric("siem_events_accepted_total", lambda value: value >= 1)
        _wait_metric("siem_detection_latency_seconds_count", lambda value: value >= 1)
        _wait_metric("siem_query_latency_seconds_count", lambda value: value >= 1)
        _wait_metric("siem_recoveries_total", lambda value: value >= 1)
        _wait_metric("siem_processing_lag_events", lambda _value: True)
        _wait_http(f"{GRAFANA}/api/health", 180)
        auth = ("admin", "lab")
        datasource = httpx.post(
            f"{GRAFANA}/api/datasources",
            auth=auth,
            json={
                "name": "Prometheus",
                "type": "prometheus",
                "url": "http://prometheus:9090",
                "access": "proxy",
                "isDefault": True,
                "uid": "prometheus",
            },
            timeout=30,
        )
        assert datasource.status_code in {200, 409}
        document = json.loads(
            (ROOT / "observability" / "grafana" / "dashboard.json").read_text(encoding="utf-8")
        )
        assert document["loaded"] is False
        document.pop("loaded")
        document["id"] = None
        for panel in document["panels"]:
            panel["datasource"] = {"type": "prometheus", "uid": "prometheus"}
        loaded = httpx.post(
            f"{GRAFANA}/api/dashboards/db",
            auth=auth,
            json={"dashboard": document, "overwrite": True},
            timeout=30,
        )
        assert loaded.status_code == 200
        fetched = httpx.get(f"{GRAFANA}/api/dashboards/uid/siem-lab", auth=auth, timeout=30)
        titles = [panel["title"] for panel in fetched.json()["dashboard"]["panels"]]
        assert titles == [
            "Ingestion",
            "Processing lag",
            "Detection latency",
            "Query latency",
            "Failure recovery",
            "Dead letters",
        ]
        proxied = httpx.get(
            f"{GRAFANA}/api/datasources/proxy/uid/prometheus/api/v1/query",
            auth=auth,
            params={"query": "siem_events_accepted_total"},
            timeout=30,
        )
        assert proxied.status_code == 200
        assert float(proxied.json()["data"]["result"][0]["value"][1]) >= 1
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def _spray(index: int) -> dict[str, object]:
    return {
        "event_id": f"SYN-EVT-FLINK-{index:04d}",
        "tenant_id": "SYN-TENANT-LANTERN",
        "epoch": 1_767_225_600 + index * 30,
        "action": "login",
        "outcome": "failure",
        "user": f"SYN-USER-FLINK-{index}",
        "src_ip": "10.9.1.1",
    }


def _produce(topic: str, rows: list[dict[str, object]]) -> None:
    from kafka import KafkaProducer

    producer = KafkaProducer(
        bootstrap_servers=BOOTSTRAP,
        acks="all",
        value_serializer=lambda value: json.dumps(value).encode("utf-8"),
    )
    try:
        for row in rows:
            producer.send(topic, row).get(timeout=30)
        producer.flush()
    finally:
        producer.close()


def _collect(
    topic: str,
    group: str,
    done: Callable[[list[dict[str, object]]], bool],
    timeout: float,
) -> list[dict[str, object]]:
    from kafka import KafkaConsumer

    consumer = KafkaConsumer(
        topic,
        bootstrap_servers=BOOTSTRAP,
        group_id=group,
        auto_offset_reset="earliest",
        enable_auto_commit=False,
        value_deserializer=lambda raw: json.loads(raw.decode("utf-8")),
    )
    found: list[dict[str, object]] = []
    deadline = time.time() + timeout
    try:
        while time.time() < deadline:
            batches = consumer.poll(timeout_ms=1000)
            for records in batches.values():
                for record in records:
                    if isinstance(record.value, dict):
                        found.append(record.value)
            if done(found):
                consumer.commit()
                return found
        return found
    finally:
        consumer.close()


def _upload_jar() -> str:
    jar = ROOT / "stream-processing" / "flink-job" / "target" / "siem-spray.jar"
    with jar.open("rb") as handle:
        response = httpx.post(
            f"{FLINK}/jars/upload",
            files={"jarfile": ("siem-spray.jar", handle, "application/java-archive")},
            timeout=120,
        )
    response.raise_for_status()
    listing = httpx.get(f"{FLINK}/jars", timeout=30).json()
    files = listing.get("files") or []
    if not files:
        raise AssertionError(listing)
    return str(files[-1]["id"])


def _run_jar(jar_id: str, args: list[str], savepoint: str | None) -> str:
    body: dict[str, object] = {"entryClass": "lab.siem.SprayJob", "programArgsList": args}
    if savepoint is not None:
        body["savepointPath"] = savepoint
    response = httpx.post(f"{FLINK}/jars/{jar_id}/run", json=body, timeout=60)
    response.raise_for_status()
    return str(response.json()["jobid"])


def _wait_job_one_of(job_id: str, states: set[str], timeout: float) -> None:
    deadline = time.time() + timeout
    last: object = None
    while time.time() < deadline:
        last = httpx.get(f"{FLINK}/jobs/{job_id}", timeout=30).json()
        current = str(last.get("state"))
        if current in states:
            return
        if current in {"FAILED", "CANCELED", "FINISHED"} and current not in states:
            detail = httpx.get(f"{FLINK}/jobs/{job_id}/exceptions", timeout=30).text
            raise AssertionError(current + " " + detail)
        time.sleep(2)
    raise AssertionError(last)


def _wait_job(job_id: str, state: str, timeout: float) -> None:
    deadline = time.time() + timeout
    last: object = None
    while time.time() < deadline:
        last = httpx.get(f"{FLINK}/jobs/{job_id}", timeout=30).json()
        current = str(last.get("state"))
        if current == state:
            return
        if state == "RUNNING" and current in {"FAILED", "CANCELED", "FINISHED"}:
            detail = httpx.get(f"{FLINK}/jobs/{job_id}/exceptions", timeout=30).text
            raise AssertionError(current + " " + detail)
        time.sleep(2)
    raise AssertionError(last)


def _wait_checkpoint(job_id: str, timeout: float) -> None:
    deadline = time.time() + timeout
    last: object = None
    while time.time() < deadline:
        last = httpx.get(f"{FLINK}/jobs/{job_id}/checkpoints", timeout=30).json()
        if int(last.get("counts", {}).get("completed", 0)) >= 1:
            return
        time.sleep(2)
    raise AssertionError(last)


def _savepoint(job_id: str) -> str:
    response = httpx.post(
        f"{FLINK}/jobs/{job_id}/savepoints",
        json={"target-directory": SAVEPOINT_DIR, "cancel-job": True},
        timeout=60,
    )
    response.raise_for_status()
    request_id = str(response.json()["request-id"])
    deadline = time.time() + 120
    last: dict[str, object] = {}
    while time.time() < deadline:
        last = httpx.get(f"{FLINK}/jobs/{job_id}/savepoints/{request_id}", timeout=30).json()
        status = last.get("status", {})
        if isinstance(status, dict) and status.get("id") == "COMPLETED":
            operation = last.get("operation", {})
            if isinstance(operation, dict) and "location" in operation:
                return str(operation["location"])
            raise AssertionError(last)
        time.sleep(2)
    raise AssertionError(last)


def _index_finding(finding: dict[str, object]) -> None:
    index = "security-findings-it"
    httpx.put(
        f"{OPENSEARCH}/{index}",
        json={
            "mappings": {
                "properties": {
                    "tenant_id": {"type": "keyword"},
                    "rule_id": {"type": "keyword"},
                }
            }
        },
        timeout=30,
    )
    stored = httpx.put(
        f"{OPENSEARCH}/{index}/_doc/spray",
        json={"tenant_id": finding["tenant_id"], "rule_id": finding["rule_id"]},
        params={"refresh": "true"},
        timeout=30,
    )
    assert stored.status_code in {200, 201}


def _search(tenant_id: str) -> int:
    body = {"query": {"bool": {"filter": [{"term": {"tenant_id": tenant_id}}]}}}
    payload = httpx.post(
        f"{OPENSEARCH}/security-findings-it/_search",
        json=body,
        timeout=30,
    ).json()
    return int(payload["hits"]["total"]["value"])


def _wait_metric(expr: str, predicate: Callable[[float], bool]) -> None:
    deadline = time.time() + 90
    last: object = None
    while time.time() < deadline:
        last = httpx.get(
            f"{PROMETHEUS}/api/v1/query",
            params={"query": expr},
            timeout=30,
        ).json()
        result = last.get("data", {}).get("result", [])
        if result:
            value = float(result[0]["value"][1])
            if predicate(value):
                return
        time.sleep(2)
    raise AssertionError(last)


def _wait_http(url: str, timeout: float) -> None:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            response = httpx.get(url, timeout=5)
            if response.status_code < 500:
                return
            last = str(response.status_code)
        except httpx.HTTPError as exc:
            last = str(exc)
        time.sleep(2)
    raise AssertionError(last)


def _wait_tcp(host: str, port: int, timeout: float) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return
        except OSError:
            time.sleep(2)
    raise AssertionError(f"{host}:{port}")

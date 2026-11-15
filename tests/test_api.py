import pytest
from fastapi.testclient import TestClient
from tests.factory import make_event

from siem_lab.api import create_app
from siem_lab.lab import Lab

ANALYST = {"authorization": "Bearer lab-analyst"}
ADMIN = {"authorization": "Bearer lab-admin"}
OTHER = {"authorization": "Bearer lab-other"}


def _lab() -> Lab:
    lab = Lab()
    lab.ingest(
        [
            make_event(
                index,
                outcome="failure",
                user=f"SYN-USER-{index}",
                src_ip="10.9.0.8",
                device="SYN-DEV-0004",
                label="attack",
            )
            for index in range(5)
        ]
    )
    return lab


def test_health_metrics_and_auth() -> None:
    client = TestClient(create_app(_lab()))
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.get("/readyz").json()["deployment"] == "NO-GO"
    assert client.get("/api/v1/findings").status_code == 401
    denied = client.get("/api/v1/findings", headers={"authorization": "Bearer nope"})
    assert denied.status_code == 401
    metrics = client.get("/metrics")
    assert b"siem_events_accepted_total" in metrics.content


def test_analyst_workflow_and_tenant_isolation() -> None:
    client = TestClient(create_app(_lab()))
    findings = client.get("/api/v1/findings", headers=ANALYST).json()["findings"]
    assert findings[0]["evidence_event_ids"]
    created = client.post(
        "/api/v1/incidents",
        headers=ANALYST,
        json={"finding_ids": [findings[0]["finding_id"]]},
    )
    assert created.status_code == 201
    incident_id = created.json()["incident_id"]
    assert created.json()["evidence_event_ids"] == findings[0]["evidence_event_ids"]
    fetched = client.get(f"/api/v1/incidents/{incident_id}", headers=ANALYST)
    assert fetched.status_code == 200
    assert client.get(f"/api/v1/incidents/{incident_id}", headers=OTHER).status_code == 404
    noted = client.post(
        f"/api/v1/incidents/{incident_id}/notes",
        headers=ANALYST,
        json={"text": "Reviewed the five failures."},
    )
    assert noted.status_code == 200
    assigned = client.post(
        f"/api/v1/incidents/{incident_id}/assign",
        headers=ANALYST,
        json={"assignee": "SYN-ANALYST-1"},
    )
    assert assigned.json()["assignee"] == "SYN-ANALYST-1"
    updated = client.post(
        f"/api/v1/incidents/{incident_id}/status",
        headers=ANALYST,
        json={"status": "investigating"},
    )
    assert updated.json()["status"] == "investigating"
    bad = client.post(
        f"/api/v1/incidents/{incident_id}/status",
        headers=ANALYST,
        json={"status": "done"},
    )
    assert bad.status_code == 400
    blank_note = client.post(
        f"/api/v1/incidents/{incident_id}/notes",
        headers=ANALYST,
        json={"text": " "},
    )
    assert blank_note.status_code == 400
    blank_assignee = client.post(
        f"/api/v1/incidents/{incident_id}/assign",
        headers=ANALYST,
        json={"assignee": " "},
    )
    assert blank_assignee.status_code == 400
    empty = client.post("/api/v1/incidents", headers=ANALYST, json={"finding_ids": []})
    assert empty.status_code == 400
    missing = client.get("/api/v1/incidents/SYN-INC-9999", headers=ANALYST)
    assert missing.status_code == 404
    assets = client.get("/api/v1/assets", headers=ANALYST).json()["assets"]
    assert assets[0]["asset_id"] == "SYN-ASSET-0004"
    assert client.get("/api/v1/assets", headers=OTHER).json()["assets"] == []
    assert client.get("/api/v1/alerts", headers=ANALYST).json()["alerts"]
    assert client.get("/api/v1/correlations", headers=ANALYST).json()["correlations"]
    audit = client.get("/api/v1/audit", headers=ANALYST).json()["audit"]
    assert any(row["action"] == "incident_opened" for row in audit)
    assert client.get("/api/v1/audit", headers=OTHER).json()["audit"] == []


def test_suppress_is_admin_only_and_skips_new_alerts() -> None:
    lab = _lab()
    client = TestClient(create_app(lab))
    rejected = client.post(
        "/api/v1/suppressions",
        headers=ANALYST,
        json={"rule_id": "password_spray"},
    )
    assert rejected.status_code == 403
    accepted = client.post(
        "/api/v1/suppressions",
        headers=ADMIN,
        json={"rule_id": "password_spray"},
    )
    assert accepted.status_code == 200
    before = len(lab.cases.alerts)
    lab.ingest(
        [
            make_event(
                20 + index,
                outcome="failure",
                user=f"SYN-USER-NEXT-{index}",
                src_ip="10.9.1.8",
                label="attack",
            )
            for index in range(5)
        ]
    )
    assert len(lab.cases.findings) == 2
    assert len(lab.cases.alerts) == before
    assert any(row["action"] == "finding_suppressed" for row in lab.cases.audit)


def test_search_outage_returns_503_and_hides_remote_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lab = _lab()
    lab.index.available = False
    client = TestClient(create_app(lab))
    assert client.get("/api/v1/events", headers=ANALYST).status_code == 503
    monkeypatch.setenv("OPENSEARCH_URL", "https://hidden.example.invalid/search")
    ready = client.get("/readyz")
    assert ready.json()["opensearch"] == "remote-blocked"
    assert "hidden.example" not in ready.text


def test_events_search_by_user() -> None:
    client = TestClient(create_app(_lab()))
    body = client.get("/api/v1/events", headers=ANALYST, params={"user": "SYN-USER-1"})
    assert body.status_code == 200
    assert len(body.json()["events"]) == 1
    assert client.get("/api/v1/events", headers=OTHER).json()["events"] == []


def test_broken_lab_state_is_500() -> None:
    app = create_app()
    app.state.lab = "nope"
    client = TestClient(app)
    assert client.get("/metrics").status_code == 500

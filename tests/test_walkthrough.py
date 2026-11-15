from fastapi.testclient import TestClient

from siem_lab.__main__ import main
from siem_lab.api import create_app
from siem_lab.events import TENANT
from siem_lab.walkthrough import run_walkthrough

ANALYST = {"authorization": "Bearer lab-analyst"}


def test_cli_prints_the_walkthrough() -> None:
    assert main(["walkthrough"]) == 0


def test_script_closes_an_incident() -> None:
    result = run_walkthrough()
    incident = result["incident"]
    assert result["accepted"] == 5
    assert incident["status"] == "closed"
    assert incident["assignee"] == "SYN-ANALYST-1"
    assert incident["tenant_id"] == TENANT
    assert len(incident["evidence_event_ids"]) == 5
    actions = [row["action"] for row in result["audit"]]
    assert "incident_opened" in actions
    assert actions[-1] == "status_changed"


def test_page_buttons_follow_the_api() -> None:
    client = TestClient(create_app())
    page = client.get("/walkthrough")
    assert page.status_code == 200
    assert "Ingest spray sample" in page.text
    assert "Resolve incident" in page.text
    sample = client.get("/api/v1/walkthrough/sample", headers=ANALYST)
    assert sample.status_code == 200
    posted = client.post("/api/v1/events", headers=ANALYST, json=sample.json())
    assert posted.status_code == 200
    assert posted.json()["accepted"] == 5
    findings = client.get("/api/v1/findings", headers=ANALYST).json()["findings"]
    assert len(findings) == 1
    opened = client.post(
        "/api/v1/incidents",
        headers=ANALYST,
        json={"finding_ids": [findings[0]["finding_id"]], "assignee": None},
    )
    assert opened.status_code == 201
    incident_id = opened.json()["incident_id"]
    assigned = client.post(
        f"/api/v1/incidents/{incident_id}/assign",
        headers=ANALYST,
        json={"assignee": "SYN-ANALYST-1"},
    )
    noted = client.post(
        f"/api/v1/incidents/{incident_id}/notes",
        headers=ANALYST,
        json={"text": "Evidence copied from the finding."},
    )
    investigating = client.post(
        f"/api/v1/incidents/{incident_id}/status",
        headers=ANALYST,
        json={"status": "investigating"},
    )
    contained = client.post(
        f"/api/v1/incidents/{incident_id}/status",
        headers=ANALYST,
        json={"status": "contained"},
    )
    closed = client.post(
        f"/api/v1/incidents/{incident_id}/status",
        headers=ANALYST,
        json={"status": "closed"},
    )
    assert assigned.status_code == 200
    assert noted.status_code == 200
    assert investigating.json()["status"] == "investigating"
    assert contained.json()["status"] == "contained"
    assert closed.json()["status"] == "closed"
    assert closed.json()["evidence_event_ids"] == findings[0]["evidence_event_ids"]

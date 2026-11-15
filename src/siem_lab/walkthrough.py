"""Scripted analyst path from a spray sample to a closed incident."""

from __future__ import annotations

from siem_lab.events import NOTICE, TENANT
from siem_lab.lab import Lab
from siem_lab.models import Event

ORIGIN_EPOCH = 1_767_225_600
NOTE = "Evidence copied from the finding."


def spray_events() -> list[Event]:
    """Five failed logins, five users, one source. The spray rule emits on the fifth."""
    return [
        Event(
            event_id=f"SYN-EVT-90{index:04d}",
            tenant_id=TENANT,
            timestamp="2026-01-02T03:00:00Z",
            epoch=ORIGIN_EPOCH + 86_400 + index * 30,
            category="auth",
            action="login",
            outcome="failure",
            user=f"SYN-USER-WALK-{index}",
            device=f"SYN-DEV-{index:04d}",
            src_ip="10.9.8.8",
            dest_ip="10.0.0.10",
            asset_id="SYN-ASSET-0000",
            label="attack",
        )
        for index in range(5)
    ]


def spray_payloads() -> list[dict[str, object]]:
    return [event.as_dict() for event in spray_events()]


def run_walkthrough(lab: Lab | None = None) -> dict[str, object]:
    state = lab or Lab()
    accepted = state.ingest(spray_events())
    finding_ids = [item.finding_id for item in state.cases.findings.values()]
    if not finding_ids:
        raise RuntimeError("spray sample produced no finding")
    incident = state.cases.open_incident(TENANT, [finding_ids[0]], None, "analyst")
    state.cases.assign(TENANT, incident.incident_id, "SYN-ANALYST-1", "analyst")
    state.cases.add_note(TENANT, incident.incident_id, NOTE, "analyst")
    state.cases.set_status(TENANT, incident.incident_id, "investigating", "analyst")
    state.cases.set_status(TENANT, incident.incident_id, "contained", "analyst")
    closed = state.cases.set_status(TENANT, incident.incident_id, "closed", "analyst")
    return {
        "notice": NOTICE,
        "accepted": accepted,
        "findings": [item.as_dict() for item in state.cases.findings.values()],
        "incident": closed.as_dict(),
        "audit": state.cases.audit_for(TENANT),
    }

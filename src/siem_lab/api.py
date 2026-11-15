"""FastAPI surface for the simulated SIEM. Search does not call OpenSearch."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel

from siem_lab.auth import AuthError, Principal, principal_for
from siem_lab.cases import CaseError
from siem_lab.gates import report
from siem_lab.index import SearchDown
from siem_lab.lab import Lab
from siem_lab.models import Event
from siem_lab.schema import SchemaError, validate
from siem_lab.walkthrough import spray_payloads


class IncidentBody(BaseModel):
    finding_ids: list[str]
    assignee: str | None = None


class NoteBody(BaseModel):
    text: str


class StatusBody(BaseModel):
    status: str


class AssignBody(BaseModel):
    assignee: str


class SuppressBody(BaseModel):
    rule_id: str


class EventBody(BaseModel):
    event_id: str
    tenant_id: str
    timestamp: str
    epoch: int
    category: str
    action: str
    outcome: str
    user: str
    device: str
    src_ip: str
    dest_ip: str = ""
    asset_id: str
    label: str


class EventsBody(BaseModel):
    events: list[EventBody]


def create_app(lab: Lab | None = None) -> FastAPI:
    app = FastAPI(title="Simulated AI SIEM lab")
    app.state.lab = lab or Lab()

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        return report()

    @app.get("/metrics")
    def metrics(request: Request) -> Response:
        payload = generate_latest(_lab(request).instruments.registry)
        return Response(content=payload, media_type=CONTENT_TYPE_LATEST)

    @app.get("/api/v1/events")
    def events(
        request: Request,
        user: str | None = None,
        device: str | None = None,
        src_ip: str | None = None,
        start: int | None = None,
        end: int | None = None,
    ) -> dict[str, object]:
        principal = _principal(request)
        lab_state = _lab(request)
        started = time.perf_counter()
        try:
            rows = lab_state.index.search(
                principal.tenant_id,
                user=user,
                device=device,
                src_ip=src_ip,
                start=start,
                end=end,
            )
        except SearchDown as exc:
            lab_state.instruments.search_unavailable.inc()
            raise HTTPException(503) from exc
        finally:
            lab_state.instruments.query_latency.observe(time.perf_counter() - started)
        return {"events": [row.as_dict() for row in rows]}

    @app.get("/api/v1/findings")
    def findings(request: Request) -> dict[str, object]:
        principal = _principal(request)
        rows = [
            item.as_dict()
            for item in _lab(request).cases.findings.values()
            if item.tenant_id == principal.tenant_id
        ]
        return {"findings": rows}

    @app.get("/api/v1/alerts")
    def alerts(request: Request) -> dict[str, object]:
        principal = _principal(request)
        rows = [
            item.as_dict()
            for item in _lab(request).cases.alerts.values()
            if item.tenant_id == principal.tenant_id
        ]
        return {"alerts": rows}

    @app.get("/api/v1/assets")
    def assets(request: Request) -> dict[str, object]:
        principal = _principal(request)
        rows = [
            item
            for (tenant_id, _asset_id), item in _lab(request).cases.assets.items()
            if tenant_id == principal.tenant_id
        ]
        return {"assets": rows}

    @app.get("/api/v1/correlations")
    def correlations(request: Request) -> dict[str, object]:
        principal = _principal(request)
        rows = [item.as_dict() for item in _lab(request).correlations(principal.tenant_id)]
        return {"correlations": rows}

    @app.get("/api/v1/audit")
    def audit(request: Request) -> dict[str, object]:
        principal = _principal(request)
        return {"audit": _lab(request).cases.audit_for(principal.tenant_id)}

    @app.get("/walkthrough", response_class=HTMLResponse)
    def walkthrough_page() -> HTMLResponse:
        for candidate in (
            Path("analyst-ui/walkthrough.html"),
            Path(__file__).resolve().parents[2] / "analyst-ui" / "walkthrough.html",
        ):
            if candidate.is_file():
                return HTMLResponse(candidate.read_text(encoding="utf-8"))
        raise HTTPException(404)

    @app.get("/api/v1/walkthrough/sample")
    def walkthrough_sample(request: Request) -> dict[str, object]:
        _principal(request)
        return {"events": spray_payloads()}

    @app.post("/api/v1/events")
    def post_events(body: EventsBody, request: Request) -> dict[str, object]:
        principal = _principal(request)
        accepted_events: list[Event] = []
        for item in body.events:
            payload = item.model_dump()
            try:
                validate(payload)
            except SchemaError as exc:
                raise HTTPException(400) from exc
            if item.tenant_id != principal.tenant_id:
                raise HTTPException(404)
            accepted_events.append(
                Event(
                    event_id=item.event_id,
                    tenant_id=item.tenant_id,
                    timestamp=item.timestamp,
                    epoch=item.epoch,
                    category=item.category,
                    action=item.action,
                    outcome=item.outcome,
                    user=item.user,
                    device=item.device,
                    src_ip=item.src_ip,
                    dest_ip=item.dest_ip,
                    asset_id=item.asset_id,
                    label=item.label,
                )
            )
        accepted = _lab(request).ingest(accepted_events)
        return {"accepted": accepted}

    @app.post("/api/v1/incidents", status_code=201)
    def open_incident(body: IncidentBody, request: Request) -> dict[str, object]:
        principal = _principal(request)
        try:
            incident = _lab(request).cases.open_incident(
                principal.tenant_id,
                body.finding_ids,
                body.assignee,
                principal.role,
            )
        except CaseError as exc:
            raise HTTPException(exc.status) from exc
        return incident.as_dict()

    @app.get("/api/v1/incidents/{incident_id}")
    def incident(incident_id: str, request: Request) -> dict[str, object]:
        principal = _principal(request)
        found = _lab(request).cases.incidents.get(incident_id)
        if found is None or found.tenant_id != principal.tenant_id:
            raise HTTPException(404)
        return found.as_dict()

    @app.post("/api/v1/incidents/{incident_id}/notes")
    def notes(incident_id: str, body: NoteBody, request: Request) -> dict[str, object]:
        principal = _principal(request)
        try:
            updated = _lab(request).cases.add_note(
                principal.tenant_id,
                incident_id,
                body.text,
                principal.role,
            )
        except CaseError as exc:
            raise HTTPException(exc.status) from exc
        return updated.as_dict()

    @app.post("/api/v1/incidents/{incident_id}/assign")
    def assign(incident_id: str, body: AssignBody, request: Request) -> dict[str, object]:
        principal = _principal(request)
        try:
            updated = _lab(request).cases.assign(
                principal.tenant_id,
                incident_id,
                body.assignee,
                principal.role,
            )
        except CaseError as exc:
            raise HTTPException(exc.status) from exc
        return updated.as_dict()

    @app.post("/api/v1/incidents/{incident_id}/status")
    def status(incident_id: str, body: StatusBody, request: Request) -> dict[str, object]:
        principal = _principal(request)
        try:
            updated = _lab(request).cases.set_status(
                principal.tenant_id,
                incident_id,
                body.status,
                principal.role,
            )
        except CaseError as exc:
            raise HTTPException(exc.status) from exc
        return updated.as_dict()

    @app.post("/api/v1/suppressions")
    def suppress(body: SuppressBody, request: Request) -> dict[str, str]:
        principal = _principal(request)
        if principal.role != "admin":
            raise HTTPException(403)
        _lab(request).cases.suppress(principal.tenant_id, body.rule_id, principal.role)
        return {"tenant_id": principal.tenant_id, "rule_id": body.rule_id, "state": "suppressed"}

    return app


def _lab(request: Request) -> Lab:
    lab_state: Any = request.app.state.lab
    if not isinstance(lab_state, Lab):
        raise HTTPException(500)
    return lab_state


def _principal(request: Request) -> Principal:
    try:
        return principal_for(request.headers.get("authorization"))
    except AuthError as exc:
        raise HTTPException(exc.status) from exc

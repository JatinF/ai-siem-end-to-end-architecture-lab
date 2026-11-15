"""In-memory incidents, alerts, and audit. A PostgreSQL server is not started."""

from __future__ import annotations

from dataclasses import dataclass, field

from siem_lab.models import Event, Finding

STATUSES = ("open", "investigating", "contained", "closed")


class CaseError(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(str(status))
        self.status = status


@dataclass
class Alert:
    alert_id: str
    tenant_id: str
    finding_id: str
    rule_id: str
    status: str
    evidence_event_ids: tuple[str, ...]
    end_offset: int

    def as_dict(self) -> dict[str, object]:
        return {
            "alert_id": self.alert_id,
            "tenant_id": self.tenant_id,
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "status": self.status,
            "evidence_event_ids": list(self.evidence_event_ids),
            "end_offset": self.end_offset,
        }


@dataclass
class Incident:
    incident_id: str
    tenant_id: str
    status: str
    assignee: str | None
    finding_ids: tuple[str, ...]
    evidence_event_ids: tuple[str, ...]
    notes: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "incident_id": self.incident_id,
            "tenant_id": self.tenant_id,
            "status": self.status,
            "assignee": self.assignee,
            "finding_ids": list(self.finding_ids),
            "evidence_event_ids": list(self.evidence_event_ids),
            "notes": list(self.notes),
        }


class CaseBook:
    def __init__(self) -> None:
        self.findings: dict[str, Finding] = {}
        self.alerts: dict[str, Alert] = {}
        self.incidents: dict[str, Incident] = {}
        self.assets: dict[tuple[str, str], dict[str, str]] = {}
        self.suppressions: set[tuple[str, str]] = set()
        self.audit: list[dict[str, str]] = []

    def publish(self, finding: Finding, evidence: list[Event]) -> str:
        if finding.finding_id in self.findings:
            return "duplicate"
        self.findings[finding.finding_id] = finding
        for event in evidence:
            self.assets[(event.tenant_id, event.asset_id)] = {
                "tenant_id": event.tenant_id,
                "asset_id": event.asset_id,
                "device": event.device,
                "last_user": event.user,
            }
        rule_id = finding.rule_id or finding.detector
        if (finding.tenant_id, rule_id) in self.suppressions:
            self._audit(
                "finding_suppressed",
                finding.tenant_id,
                actor="system",
                finding_id=finding.finding_id,
                rule_id=rule_id,
            )
            return "suppressed"
        alert_id = f"SYN-ALERT-{len(self.alerts) + 1:04d}"
        self.alerts[alert_id] = Alert(
            alert_id=alert_id,
            tenant_id=finding.tenant_id,
            finding_id=finding.finding_id,
            rule_id=rule_id,
            status="open",
            evidence_event_ids=finding.evidence_event_ids,
            end_offset=finding.end_offset,
        )
        self._audit(
            "alert_opened",
            finding.tenant_id,
            actor="system",
            alert_id=alert_id,
            finding_id=finding.finding_id,
        )
        return "alert"

    def suppress(self, tenant_id: str, rule_id: str, actor: str) -> None:
        self.suppressions.add((tenant_id, rule_id))
        self._audit("suppression_added", tenant_id, actor=actor, rule_id=rule_id)

    def open_incident(
        self,
        tenant_id: str,
        finding_ids: list[str],
        assignee: str | None,
        actor: str,
    ) -> Incident:
        if not finding_ids:
            raise CaseError(400)
        chosen: list[Finding] = []
        for finding_id in finding_ids:
            finding = self.findings.get(finding_id)
            if finding is None or finding.tenant_id != tenant_id:
                raise CaseError(404)
            chosen.append(finding)
        evidence: list[str] = []
        for finding in chosen:
            for event_id in finding.evidence_event_ids:
                if event_id not in evidence:
                    evidence.append(event_id)
        incident = Incident(
            incident_id=f"SYN-INC-{len(self.incidents) + 1:04d}",
            tenant_id=tenant_id,
            status="open",
            assignee=assignee,
            finding_ids=tuple(finding_ids),
            evidence_event_ids=tuple(evidence),
        )
        self.incidents[incident.incident_id] = incident
        self._audit(
            "incident_opened",
            tenant_id,
            actor=actor,
            incident_id=incident.incident_id,
        )
        return incident

    def set_status(self, tenant_id: str, incident_id: str, status: str, actor: str) -> Incident:
        if status not in STATUSES:
            raise CaseError(400)
        incident = self._owned(tenant_id, incident_id)
        incident.status = status
        self._audit(
            "status_changed",
            tenant_id,
            actor=actor,
            incident_id=incident_id,
            status=status,
        )
        return incident

    def assign(self, tenant_id: str, incident_id: str, assignee: str, actor: str) -> Incident:
        if assignee.strip() == "":
            raise CaseError(400)
        incident = self._owned(tenant_id, incident_id)
        incident.assignee = assignee
        self._audit(
            "assigned",
            tenant_id,
            actor=actor,
            incident_id=incident_id,
            assignee=assignee,
        )
        return incident

    def add_note(self, tenant_id: str, incident_id: str, text: str, actor: str) -> Incident:
        if text.strip() == "":
            raise CaseError(400)
        incident = self._owned(tenant_id, incident_id)
        incident.notes.append({"actor": actor, "text": text})
        self._audit("note_added", tenant_id, actor=actor, incident_id=incident_id)
        return incident

    def drop_after(self, offset: int) -> int:
        removed = [item for item in self.findings.values() if item.end_offset > offset]
        for finding in removed:
            del self.findings[finding.finding_id]
            self._audit(
                "finding_withdrawn",
                finding.tenant_id,
                actor="system",
                finding_id=finding.finding_id,
            )
        stale = [alert_id for alert_id, alert in self.alerts.items() if alert.end_offset > offset]
        for alert_id in stale:
            del self.alerts[alert_id]
        return len(removed)

    def audit_for(self, tenant_id: str) -> list[dict[str, str]]:
        return [row for row in self.audit if row.get("tenant_id") == tenant_id]

    def _owned(self, tenant_id: str, incident_id: str) -> Incident:
        incident = self.incidents.get(incident_id)
        if incident is None or incident.tenant_id != tenant_id:
            raise CaseError(404)
        return incident

    def _audit(self, action: str, tenant_id: str, **details: str) -> None:
        row = {"action": action, "tenant_id": tenant_id}
        row.update(details)
        self.audit.append(row)

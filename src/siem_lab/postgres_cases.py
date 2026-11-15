"""PostgreSQL case book. The in-process CaseBook does not open a connection."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Protocol

from siem_lab.cases import STATUSES, Alert, CaseError, Incident
from siem_lab.models import Event, Finding

INSERT_FINDING = (
    "INSERT INTO findings (finding_id, tenant_id, detector, rule_id, evidence_event_ids, "
    "start_time, end_time, end_offset, summary, score, score_kind) "
    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
)
INSERT_ALERT = (
    "INSERT INTO alerts (alert_id, tenant_id, finding_id, rule_id, status, "
    "evidence_event_ids, end_offset) VALUES (%s, %s, %s, %s, %s, %s, %s)"
)
INSERT_INCIDENT = (
    "INSERT INTO incidents (incident_id, tenant_id, status, assignee, finding_ids, "
    "evidence_event_ids, notes) VALUES (%s, %s, %s, %s, %s, %s, %s)"
)
INSERT_AUDIT = (
    "INSERT INTO audit_log (tenant_id, action, actor, detail) VALUES (%s, %s, %s, %s)"
)
INSERT_SUPPRESSION = "INSERT INTO suppressions (tenant_id, rule_id) VALUES (%s, %s)"
UPDATE_INCIDENT = (
    "UPDATE incidents SET status = %s, assignee = %s, notes = %s "
    "WHERE incident_id = %s AND tenant_id = %s"
)
DELETE_FINDING = "DELETE FROM findings WHERE finding_id = %s"
DELETE_ALERT = "DELETE FROM alerts WHERE alert_id = %s"
SELECT_FINDINGS = (
    "SELECT finding_id, tenant_id, detector, rule_id, evidence_event_ids, start_time, "
    "end_time, end_offset, summary, score, score_kind FROM findings"
)
SELECT_ALERTS = (
    "SELECT alert_id, tenant_id, finding_id, rule_id, status, evidence_event_ids, end_offset "
    "FROM alerts"
)
SELECT_INCIDENTS = (
    "SELECT incident_id, tenant_id, status, assignee, finding_ids, evidence_event_ids, notes "
    "FROM incidents"
)
SELECT_AUDIT = "SELECT action, tenant_id, actor, detail FROM audit_log ORDER BY audit_id"
SELECT_SUPPRESSIONS = "SELECT tenant_id, rule_id FROM suppressions"


class Cursor(Protocol):
    def execute(self, sql: str, params: Sequence[object] = ()) -> object: ...

    def fetchall(self) -> list[tuple[object, ...]]: ...


class Connection(Protocol):
    def cursor(self) -> Cursor: ...

    def commit(self) -> None: ...


class PostgresCaseBook:
    """Incidents, ownership, status, and audit stored in PostgreSQL."""

    def __init__(self, connection: Connection) -> None:
        self._connection = connection
        self.findings: dict[str, Finding] = {}
        self.alerts: dict[str, Alert] = {}
        self.incidents: dict[str, Incident] = {}
        self.assets: dict[tuple[str, str], dict[str, str]] = {}
        self.suppressions: set[tuple[str, str]] = set()
        self.audit: list[dict[str, str]] = []
        self._load()

    def publish(self, finding: Finding, evidence: list[Event]) -> str:
        if finding.finding_id in self.findings:
            return "duplicate"
        self.findings[finding.finding_id] = finding
        self._execute(
            INSERT_FINDING,
            (
                finding.finding_id,
                finding.tenant_id,
                finding.detector,
                finding.rule_id or "",
                json.dumps(list(finding.evidence_event_ids)),
                finding.start,
                finding.end,
                finding.end_offset,
                finding.summary,
                "" if finding.score is None else repr(finding.score),
                finding.score_kind,
            ),
        )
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
            self._connection.commit()
            return "suppressed"
        alert_id = f"SYN-ALERT-{len(self.alerts) + 1:04d}"
        alert = Alert(
            alert_id=alert_id,
            tenant_id=finding.tenant_id,
            finding_id=finding.finding_id,
            rule_id=rule_id,
            status="open",
            evidence_event_ids=finding.evidence_event_ids,
            end_offset=finding.end_offset,
        )
        self.alerts[alert_id] = alert
        self._execute(
            INSERT_ALERT,
            (
                alert.alert_id,
                alert.tenant_id,
                alert.finding_id,
                alert.rule_id,
                alert.status,
                json.dumps(list(alert.evidence_event_ids)),
                alert.end_offset,
            ),
        )
        self._audit(
            "alert_opened",
            finding.tenant_id,
            actor="system",
            alert_id=alert_id,
            finding_id=finding.finding_id,
        )
        self._connection.commit()
        return "alert"

    def suppress(self, tenant_id: str, rule_id: str, actor: str) -> None:
        self.suppressions.add((tenant_id, rule_id))
        self._execute(INSERT_SUPPRESSION, (tenant_id, rule_id))
        self._audit("suppression_added", tenant_id, actor=actor, rule_id=rule_id)
        self._connection.commit()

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
        self._write_incident(incident)
        self._audit(
            "incident_opened",
            tenant_id,
            actor=actor,
            incident_id=incident.incident_id,
        )
        self._connection.commit()
        return incident

    def set_status(self, tenant_id: str, incident_id: str, status: str, actor: str) -> Incident:
        if status not in STATUSES:
            raise CaseError(400)
        incident = self._owned(tenant_id, incident_id)
        incident.status = status
        self._write_incident(incident)
        self._audit(
            "status_changed",
            tenant_id,
            actor=actor,
            incident_id=incident_id,
            status=status,
        )
        self._connection.commit()
        return incident

    def assign(self, tenant_id: str, incident_id: str, assignee: str, actor: str) -> Incident:
        if assignee.strip() == "":
            raise CaseError(400)
        incident = self._owned(tenant_id, incident_id)
        incident.assignee = assignee
        self._write_incident(incident)
        self._audit(
            "assigned",
            tenant_id,
            actor=actor,
            incident_id=incident_id,
            assignee=assignee,
        )
        self._connection.commit()
        return incident

    def add_note(self, tenant_id: str, incident_id: str, text: str, actor: str) -> Incident:
        if text.strip() == "":
            raise CaseError(400)
        incident = self._owned(tenant_id, incident_id)
        incident.notes.append({"actor": actor, "text": text})
        self._write_incident(incident)
        self._audit("note_added", tenant_id, actor=actor, incident_id=incident_id)
        self._connection.commit()
        return incident

    def drop_after(self, offset: int) -> int:
        removed = [item for item in self.findings.values() if item.end_offset > offset]
        for finding in removed:
            del self.findings[finding.finding_id]
            self._execute(DELETE_FINDING, (finding.finding_id,))
            self._audit(
                "finding_withdrawn",
                finding.tenant_id,
                actor="system",
                finding_id=finding.finding_id,
            )
        stale = [alert_id for alert_id, alert in self.alerts.items() if alert.end_offset > offset]
        for alert_id in stale:
            del self.alerts[alert_id]
            self._execute(DELETE_ALERT, (alert_id,))
        self._connection.commit()
        return len(removed)

    def audit_for(self, tenant_id: str) -> list[dict[str, str]]:
        return [row for row in self.audit if row.get("tenant_id") == tenant_id]

    def _owned(self, tenant_id: str, incident_id: str) -> Incident:
        incident = self.incidents.get(incident_id)
        if incident is None or incident.tenant_id != tenant_id:
            raise CaseError(404)
        return incident

    def _write_incident(self, incident: Incident) -> None:
        notes = json.dumps(incident.notes)
        finding_ids = json.dumps(list(incident.finding_ids))
        evidence = json.dumps(list(incident.evidence_event_ids))
        if incident.incident_id not in self._persisted_incidents():
            self._execute(
                INSERT_INCIDENT,
                (
                    incident.incident_id,
                    incident.tenant_id,
                    incident.status,
                    incident.assignee,
                    finding_ids,
                    evidence,
                    notes,
                ),
            )
            return
        self._execute(
            UPDATE_INCIDENT,
            (
                incident.status,
                incident.assignee,
                notes,
                incident.incident_id,
                incident.tenant_id,
            ),
        )

    def _persisted_incidents(self) -> set[str]:
        rows = self._fetch(SELECT_INCIDENTS)
        return {str(row[0]) for row in rows}

    def _audit(self, action: str, tenant_id: str, **details: str) -> None:
        row = {"action": action, "tenant_id": tenant_id}
        row.update(details)
        self.audit.append(row)
        actor = details.get("actor", "")
        detail = {key: value for key, value in details.items() if key != "actor"}
        self._execute(INSERT_AUDIT, (tenant_id, action, actor, json.dumps(detail)))

    def _load(self) -> None:
        self.findings = {}
        for row in self._fetch(SELECT_FINDINGS):
            rule_id = str(row[3])
            score_text = str(row[9])
            finding = Finding(
                finding_id=str(row[0]),
                tenant_id=str(row[1]),
                detector=str(row[2]),
                rule_id=None if rule_id == "" else rule_id,
                evidence_event_ids=_string_tuple(json.loads(str(row[4]))),
                start=str(row[5]),
                end=str(row[6]),
                end_offset=int(str(row[7])),
                summary=str(row[8]),
                score=None if score_text == "" else float(score_text),
                score_kind=str(row[10]),
            )
            self.findings[finding.finding_id] = finding
        self.alerts = {}
        for row in self._fetch(SELECT_ALERTS):
            alert = Alert(
                alert_id=str(row[0]),
                tenant_id=str(row[1]),
                finding_id=str(row[2]),
                rule_id=str(row[3]),
                status=str(row[4]),
                evidence_event_ids=_string_tuple(json.loads(str(row[5]))),
                end_offset=int(str(row[6])),
            )
            self.alerts[alert.alert_id] = alert
        self.incidents = {}
        for row in self._fetch(SELECT_INCIDENTS):
            assignee = None if row[3] is None else str(row[3])
            incident = Incident(
                incident_id=str(row[0]),
                tenant_id=str(row[1]),
                status=str(row[2]),
                assignee=assignee,
                finding_ids=_string_tuple(json.loads(str(row[4]))),
                evidence_event_ids=_string_tuple(json.loads(str(row[5]))),
                notes=_notes(json.loads(str(row[6]))),
            )
            self.incidents[incident.incident_id] = incident
        self.suppressions = set()
        for row in self._fetch(SELECT_SUPPRESSIONS):
            self.suppressions.add((str(row[0]), str(row[1])))
        self.audit = []
        for row in self._fetch(SELECT_AUDIT):
            loaded = json.loads(str(row[3]))
            if not isinstance(loaded, dict):
                raise RuntimeError("audit detail")
            record = {"action": str(row[0]), "tenant_id": str(row[1]), "actor": str(row[2])}
            record.update({str(key): str(value) for key, value in loaded.items()})
            self.audit.append(record)

    def _execute(self, sql: str, params: Sequence[object]) -> None:
        self._connection.cursor().execute(sql, params)

    def _fetch(self, sql: str) -> list[tuple[object, ...]]:
        cursor = self._connection.cursor()
        cursor.execute(sql)
        return cursor.fetchall()


def apply_schema(connection: Connection, script: str) -> None:
    cursor = connection.cursor()
    buffer: list[str] = []
    for line in script.splitlines():
        stripped = line.strip()
        if stripped.startswith("--") or stripped == "":
            continue
        buffer.append(stripped)
        if stripped.endswith(";"):
            cursor.execute(" ".join(buffer))
            buffer = []
    connection.commit()


def _string_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise RuntimeError("expected list")
    return tuple(str(item) for item in value)


def _notes(value: object) -> list[dict[str, str]]:
    if not isinstance(value, list):
        raise RuntimeError("expected notes")
    notes: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, dict):
            raise RuntimeError("expected note")
        notes.append({str(key): str(text) for key, text in item.items()})
    return notes


def connect_postgres(dsn: str) -> PostgresCaseBook:
    import psycopg

    connection = psycopg.connect(dsn)
    return PostgresCaseBook(connection)

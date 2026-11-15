"""PostgreSQL case book against an in-memory cursor. No server is started."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from siem_lab.cases import CaseError
from siem_lab.models import Finding
from siem_lab.postgres_cases import (
    DELETE_ALERT,
    DELETE_FINDING,
    INSERT_ALERT,
    INSERT_AUDIT,
    INSERT_FINDING,
    INSERT_INCIDENT,
    INSERT_SUPPRESSION,
    SELECT_ALERTS,
    SELECT_AUDIT,
    SELECT_FINDINGS,
    SELECT_INCIDENTS,
    SELECT_SUPPRESSIONS,
    UPDATE_INCIDENT,
    PostgresCaseBook,
    apply_schema,
)

ROOT_SCHEMA = (
    Path(__file__).resolve().parents[1] / "infrastructure" / "postgres" / "schema.sql"
)


class FakeCursor:
    def __init__(self, store: FakeStore) -> None:
        self._store = store
        self._rows: list[tuple[object, ...]] = []

    def execute(self, sql: str, params: Sequence[object] = ()) -> object:
        self._rows = self._store.apply(sql, tuple(params))
        return None

    def fetchall(self) -> list[tuple[object, ...]]:
        return list(self._rows)


class FakeStore:
    def __init__(self) -> None:
        self.findings: dict[str, tuple[object, ...]] = {}
        self.alerts: dict[str, tuple[object, ...]] = {}
        self.incidents: dict[str, tuple[object, ...]] = {}
        self.suppressions: list[tuple[object, ...]] = []
        self.audit: list[tuple[int, tuple[object, ...]]] = []
        self._audit_id = 0

    def cursor(self) -> FakeCursor:
        return FakeCursor(self)

    def commit(self) -> None:
        return None

    def apply(self, sql: str, params: tuple[object, ...]) -> list[tuple[object, ...]]:
        if sql.startswith("CREATE"):
            return []
        if sql == INSERT_FINDING:
            self.findings[str(params[0])] = params
            return []
        if sql == INSERT_ALERT:
            self.alerts[str(params[0])] = params
            return []
        if sql == INSERT_INCIDENT:
            self.incidents[str(params[0])] = params
            return []
        if sql == UPDATE_INCIDENT:
            status, assignee, notes, incident_id, tenant_id = params
            current = self.incidents[str(incident_id)]
            if current[1] != tenant_id:
                return []
            self.incidents[str(incident_id)] = (
                current[0],
                current[1],
                status,
                assignee,
                current[4],
                current[5],
                notes,
            )
            return []
        if sql == INSERT_AUDIT:
            self._audit_id += 1
            self.audit.append((self._audit_id, params))
            return []
        if sql == INSERT_SUPPRESSION:
            self.suppressions.append(params)
            return []
        if sql == DELETE_FINDING:
            self.findings.pop(str(params[0]), None)
            return []
        if sql == DELETE_ALERT:
            self.alerts.pop(str(params[0]), None)
            return []
        if sql == SELECT_FINDINGS:
            return list(self.findings.values())
        if sql == SELECT_ALERTS:
            return list(self.alerts.values())
        if sql == SELECT_INCIDENTS:
            return list(self.incidents.values())
        if sql == SELECT_SUPPRESSIONS:
            return list(self.suppressions)
        if sql == SELECT_AUDIT:
            ordered = sorted(self.audit, key=lambda item: item[0])
            projected: list[tuple[object, ...]] = []
            for _audit_id, row in ordered:
                projected.append((row[1], row[0], row[2], row[3]))
            return projected
        raise AssertionError(sql)


def _finding() -> Finding:
    return Finding(
        finding_id="SYN-FIND-0001",
        tenant_id="SYN-TENANT-LANTERN",
        detector="rules",
        rule_id="password_spray",
        evidence_event_ids=("SYN-EVT-000001", "SYN-EVT-000002"),
        start="2026-01-02T03:00:00Z",
        end="2026-01-02T03:02:00Z",
        end_offset=5,
        summary="Five accounts failed.",
        score=None,
        score_kind="rule",
    )


def test_incident_survives_a_new_book() -> None:
    store = FakeStore()
    apply_schema(store, ROOT_SCHEMA.read_text(encoding="utf-8"))
    first = PostgresCaseBook(store)
    assert first.publish(_finding(), []) == "alert"
    incident = first.open_incident(
        "SYN-TENANT-LANTERN",
        ["SYN-FIND-0001"],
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
    first.set_status("SYN-TENANT-LANTERN", incident.incident_id, "contained", "analyst")
    first.set_status("SYN-TENANT-LANTERN", incident.incident_id, "closed", "analyst")
    second = PostgresCaseBook(store)
    restored = second.incidents[incident.incident_id]
    assert restored.status == "closed"
    assert restored.assignee == "SYN-ANALYST-1"
    assert restored.evidence_event_ids == ("SYN-EVT-000001", "SYN-EVT-000002")
    assert restored.notes == [
        {"actor": "analyst", "text": "Evidence copied from the finding."}
    ]
    actions = [row["action"] for row in second.audit_for("SYN-TENANT-LANTERN")]
    assert actions == [
        "alert_opened",
        "incident_opened",
        "assigned",
        "note_added",
        "status_changed",
        "status_changed",
        "status_changed",
    ]
    with pytest.raises(CaseError) as caught:
        second.open_incident("SYN-TENANT-OTHER", ["SYN-FIND-0001"], None, "analyst")
    assert caught.value.status == 404


def test_drop_after_keeps_the_incident() -> None:
    store = FakeStore()
    first = PostgresCaseBook(store)
    first.publish(_finding(), [])
    incident = first.open_incident(
        "SYN-TENANT-LANTERN",
        ["SYN-FIND-0001"],
        "SYN-ANALYST-1",
        "analyst",
    )
    assert first.drop_after(1) == 1
    second = PostgresCaseBook(store)
    assert second.findings == {}
    assert incident.incident_id in second.incidents
    assert second.audit_for("SYN-TENANT-LANTERN")[-1]["action"] == "finding_withdrawn"

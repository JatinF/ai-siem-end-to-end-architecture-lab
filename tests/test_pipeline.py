import pytest
from tests.factory import make_event

from siem_lab.cases import CaseError
from siem_lab.catalog import UNCATALOGUED, asset_for
from siem_lab.correlation import correlate
from siem_lab.events import DATASET, NOTICE, TENANT, generate_labeled, generate_load
from siem_lab.index import SearchDown
from siem_lab.lab import Lab
from siem_lab.log import EventLog
from siem_lab.models import Finding
from siem_lab.schema import REQUIRED, SchemaError, validate


def test_catalog_and_schema() -> None:
    assert asset_for("SYN-DEV-0007") == "SYN-ASSET-0007"
    assert asset_for("laptop") == UNCATALOGUED
    assert asset_for("SYN-DEV-abc") == UNCATALOGUED
    event = make_event(1)
    validate(event.as_dict())
    assert "dest_ip" not in REQUIRED
    with pytest.raises(SchemaError):
        validate({"event_id": ""})
    payload = event.as_dict()
    payload["tenant_id"] = "other"
    with pytest.raises(SchemaError, match="tenant_id"):
        validate(payload)
    payload = event.as_dict()
    payload["epoch"] = "1"
    with pytest.raises(SchemaError, match="epoch"):
        validate(payload)
    payload = event.as_dict()
    payload["label"] = "unknown"
    with pytest.raises(SchemaError, match="label"):
        validate(payload)


def test_ingest_enriches_dedups_and_dead_letters() -> None:
    lab = Lab()
    good = make_event(1, device="SYN-DEV-0007", asset_id="ATTACKER-SET")
    bad = make_event(2, label="nope")
    assert lab.ingest([good, bad, good]) == 1
    assert lab.log.events[0].asset_id == "SYN-ASSET-0007"
    assert lab.log.duplicates == 1
    assert lab.log.dead_letters == ["label"]
    assert len(lab.index.search(TENANT, user=good.user)) == 1


def test_replay_and_search_scopes() -> None:
    lab = Lab()
    events = [make_event(index, user=f"SYN-USER-{index}") for index in range(5)]
    other = make_event(9, tenant_id="SYN-TENANT-OTHER", user="SYN-USER-OTHER")
    lab.ingest([*events, other])
    replayed = lab.log.replay(2)
    assert replayed[0].event_id == events[2].event_id
    with pytest.raises(ValueError, match="offset"):
        lab.log.replay(-1)
    found = lab.index.search(TENANT, user="SYN-USER-1", start=events[1].epoch, end=events[1].epoch)
    assert [item.event_id for item in found] == [events[1].event_id]
    assert lab.index.search("SYN-TENANT-OTHER", device=other.device)[0].event_id == other.event_id
    assert lab.index.search(TENANT, src_ip=events[0].src_ip)
    ranged = lab.index.search(TENANT, start=events[1].epoch, end=events[3].epoch)
    assert [item.event_id for item in ranged] == [
        events[1].event_id,
        events[2].event_id,
        events[3].event_id,
    ]


def test_search_outage_still_allows_an_incident() -> None:
    lab = Lab()
    lab.ingest(
        [
            make_event(1, action="privilege_change", outcome="success", label="attack"),
        ]
    )
    lab.index.available = False
    with pytest.raises(SearchDown):
        lab.index.search(TENANT, user="SYN-USER-0001")
    finding_id = next(iter(lab.cases.findings))
    incident = lab.cases.open_incident(TENANT, [finding_id], "SYN-ANALYST-1", "analyst")
    assert incident.evidence_event_ids == (lab.log.events[0].event_id,)
    lab.rebuild_index()
    assert lab.index.search(TENANT, user="SYN-USER-0001")


def test_checkpoint_recovery_keeps_evidence() -> None:
    events = generate_labeled(3000)
    assert DATASET == "siem-v1-seed-17"
    assert NOTICE == "SYNTHETIC_SIEM_NOT_A_PRODUCTION_SYSTEM"
    clean = Lab()
    clean.ingest(events)
    expected = {item.evidence_event_ids for item in clean.cases.findings.values()}
    lab = Lab()
    lab.ingest(events[:1200])
    lab.checkpoint()
    lab.ingest(events[1200:])
    removed = lab.recover()
    assert removed > 0
    restored = {item.evidence_event_ids for item in lab.cases.findings.values()}
    assert restored == expected
    with pytest.raises(RuntimeError, match="no checkpoint"):
        Lab().recover()


def test_duplicate_replay_does_not_double_findings() -> None:
    events = [
        make_event(index, outcome="failure", user=f"SYN-USER-{index}", src_ip="10.9.0.8")
        for index in range(5)
    ]
    lab = Lab()
    lab.ingest(events)
    assert len(lab.cases.findings) == 1
    lab.ingest(events)
    assert lab.log.duplicates == 5
    assert len(lab.cases.findings) == 1
    assert len(lab.log.replay(0)) == 5


def test_correlations_group_a_shared_source() -> None:
    lab = Lab()
    lab.ingest(
        [
            make_event(1, action="privilege_change", outcome="success", src_ip="10.4.0.9"),
            make_event(
                2,
                action="privilege_change",
                outcome="success",
                src_ip="10.4.0.9",
                user="SYN-USER-0002",
            ),
        ]
    )
    groups = lab.correlations(TENANT)
    assert len(groups) == 1
    assert len(groups[0].finding_ids) == 2
    alone = Lab()
    alone.ingest([make_event(1, action="privilege_change", outcome="success")])
    assert alone.correlations(TENANT) == []


def test_case_validation() -> None:
    lab = Lab()
    lab.ingest([make_event(1, action="privilege_change", outcome="success", label="attack")])
    finding_id = next(iter(lab.cases.findings))
    with pytest.raises(CaseError, match="400"):
        lab.cases.open_incident(TENANT, [], None, "analyst")
    incident = lab.cases.open_incident(TENANT, [finding_id], None, "analyst")
    with pytest.raises(CaseError, match="400"):
        lab.cases.set_status(TENANT, incident.incident_id, "done", "analyst")
    with pytest.raises(CaseError, match="400"):
        lab.cases.add_note(TENANT, incident.incident_id, "  ", "analyst")
    with pytest.raises(CaseError, match="400"):
        lab.cases.assign(TENANT, incident.incident_id, " ", "analyst")
    with pytest.raises(CaseError, match="404"):
        lab.cases.open_incident("SYN-TENANT-OTHER", [finding_id], None, "analyst")
    lab.cases.suppress(TENANT, "privilege_change", "admin")
    follow = make_event(
        3,
        action="privilege_change",
        outcome="success",
        user="SYN-USER-0009",
        label="attack",
    )
    lab.ingest([follow])
    assert any(row["action"] == "finding_suppressed" for row in lab.cases.audit)
    privilege_alerts = [
        alert for alert in lab.cases.alerts.values() if alert.rule_id == "privilege_change"
    ]
    assert len(privilege_alerts) == 1
    finding = next(iter(lab.cases.findings.values()))
    assert lab.cases.publish(finding, []) == "duplicate"
    with pytest.raises(CaseError, match="404"):
        lab.cases.set_status(TENANT, "SYN-INC-NOPE", "open", "analyst")


def test_append_many_and_out_of_range_filters() -> None:
    log = EventLog()
    assert log.append_many([make_event(1), make_event(1), make_event(2)]) == 2
    lab = Lab()
    event = make_event(1)
    lab.ingest([event])
    assert lab.index.search(TENANT, user=event.user, start=event.epoch + 1) == []
    assert lab.index.search(TENANT, user=event.user, end=event.epoch - 1) == []


def test_short_generator_skips_scenarios_that_do_not_fit() -> None:
    assert len(generate_labeled(20)) == 20
    assert len(generate_load(4)) == 4


def test_correlation_uses_unknown_when_evidence_is_missing() -> None:
    first = Finding(
        finding_id="SYN-FIND-1",
        tenant_id=TENANT,
        detector="rules",
        rule_id="privilege_change",
        evidence_event_ids=("missing-1",),
        start="2026-01-01T00:00:00Z",
        end="2026-01-01T00:00:00Z",
        end_offset=1,
        summary="one",
        score=None,
        score_kind="rule",
    )
    second = Finding(
        finding_id="SYN-FIND-2",
        tenant_id=TENANT,
        detector="rules",
        rule_id="privilege_change",
        evidence_event_ids=("missing-2",),
        start="2026-01-01T00:00:00Z",
        end="2026-01-01T00:00:00Z",
        end_offset=2,
        summary="two",
        score=None,
        score_kind="rule",
    )
    groups = correlate([first, second], {})
    assert groups[0].src_ip == "unknown"

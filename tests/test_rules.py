from pathlib import Path

import pytest
from tests.factory import make_event

from siem_lab.rules import WINDOW, RuleEngine, load_rule_directory, load_thresholds

ROOT = Path(__file__).resolve().parents[1]


def test_spray_emits_once_with_the_threshold_bucket() -> None:
    events = [
        make_event(
            index,
            outcome="failure",
            user=f"SYN-USER-{index}",
            src_ip="10.9.0.8",
            label="attack",
        )
        for index in range(8)
    ]
    engine = RuleEngine()
    engine.process(events)
    engine.process(events)
    findings = engine.state.findings
    assert len(findings) == 1
    assert findings[0].rule_id == "password_spray"
    assert len(findings[0].evidence_event_ids) == 5
    assert findings[0].score is None
    assert findings[0].score_kind == "rule"


def test_four_account_burst_does_not_spray() -> None:
    events = [
        make_event(index, outcome="failure", user=f"SYN-USER-{index}", src_ip="10.7.0.3")
        for index in range(4)
    ]
    engine = RuleEngine()
    engine.process(events)
    assert engine.state.findings == []


def test_benign_nat_burst_still_matches_the_spray_rule() -> None:
    events = [
        make_event(
            index,
            outcome="failure",
            user=f"SYN-USER-NAT-{index}",
            src_ip="10.8.0.4",
            label="benign",
        )
        for index in range(6)
    ]
    engine = RuleEngine()
    engine.process(events)
    assert len(engine.state.findings) == 1
    assert engine.state.findings[0].evidence_event_ids[-1] == events[4].event_id


def test_suspicious_login_cites_only_the_success() -> None:
    user = "SYN-USER-SUS-1"
    events = [
        make_event(index, outcome="failure", user=user, src_ip="10.6.0.2", label="benign")
        for index in range(3)
    ]
    events.append(make_event(3, outcome="success", user=user, src_ip="10.6.0.2", label="attack"))
    engine = RuleEngine()
    engine.process(events)
    assert [item.rule_id for item in engine.state.findings] == ["suspicious_login"]
    assert engine.state.findings[0].evidence_event_ids == (events[3].event_id,)


def test_old_failures_are_pruned() -> None:
    user = "SYN-USER-OLD"
    events = [
        make_event(index, outcome="failure", user=user, epoch=1_000 + index, label="benign")
        for index in range(3)
    ]
    events.append(
        make_event(3, outcome="success", user=user, epoch=1_000 + 700, label="attack")
    )
    engine = RuleEngine()
    engine.process(events)
    assert engine.state.findings == []


def test_privilege_change() -> None:
    events = [
        make_event(
            1,
            action="privilege_change",
            outcome="success",
            category="endpoint",
            label="attack",
        )
    ]
    engine = RuleEngine()
    engine.process(events)
    assert engine.state.findings[0].rule_id == "privilege_change"
    assert engine.state.findings[0].evidence_event_ids == (events[0].event_id,)


def test_checkpoint_restore_matches_a_clean_evidence_set() -> None:
    events = [
        make_event(index, outcome="failure", user=f"SYN-USER-{index}", src_ip="10.9.0.8")
        for index in range(8)
    ]
    events.append(
        make_event(8, action="privilege_change", outcome="success", label="attack")
    )
    clean = RuleEngine()
    clean.process(events)
    expected = {item.evidence_event_ids for item in clean.state.findings}
    engine = RuleEngine()
    engine.process(events, end=4)
    engine.save()
    engine.process(events)
    engine.state.failures["tampered"] = [1]
    engine.crash_and_restore()
    assert "tampered" not in engine.state.failures
    assert all(item.end_offset <= 4 for item in engine.state.findings)
    engine.process(events)
    assert {item.evidence_event_ids for item in engine.state.findings} == expected


def test_crash_without_a_checkpoint() -> None:
    with pytest.raises(RuntimeError, match="no checkpoint"):
        RuleEngine().crash_and_restore()


def test_shipped_yaml_matches_the_engine_defaults() -> None:
    spray, prior = load_rule_directory(str(ROOT / "detection" / "rules"))
    engine = RuleEngine(spray_users=spray, prior_failures=prior)
    assert (engine.spray_users, engine.prior_failures) == (5, 3)
    assert WINDOW == 600
    text = (ROOT / "detection" / "rules" / "password_spray.yaml").read_text(encoding="utf-8")
    assert "window_seconds: 600" in text


def test_load_thresholds_rejects_a_list(tmp_path: Path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text("- 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="rules"):
        load_thresholds(str(path))


def test_load_rule_directory_requires_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="rules"):
        load_rule_directory(str(tmp_path))


def test_load_thresholds_reads_both_keys(tmp_path: Path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text("threshold_distinct_users: 5\nmin_prior_failures: 3\n", encoding="utf-8")
    assert load_thresholds(str(path)) == (5, 3)


def test_load_rule_directory_rejects_bad_documents(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text("- 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="rules"):
        load_rule_directory(str(tmp_path))
    for path in tmp_path.glob("*.yaml"):
        path.unlink()
    (tmp_path / "partial.yaml").write_text("id: privilege_change\n", encoding="utf-8")
    with pytest.raises(ValueError, match="rules"):
        load_rule_directory(str(tmp_path))

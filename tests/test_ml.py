from dataclasses import replace

import numpy as np
import pytest
from tests.factory import make_event

from siem_lab.decision import TRAIN_FRACTION
from siem_lab.events import generate_labeled
from siem_lab.ml import _matrix, _metrics, compare, feature_row
from siem_lab.models import FEATURE_NAMES
from siem_lab.rules import RuleEngine


def test_labeled_splits_contain_both_classes() -> None:
    events = generate_labeled(3000)
    cut = int(len(events) * TRAIN_FRACTION)
    assert cut == 2100
    for subset in (events[:cut], events[cut:]):
        assert {event.label for event in subset} == {"attack", "benign"}


def test_labels_do_not_change_features() -> None:
    events = [make_event(index, label="benign") for index in range(12)]
    events[3] = replace(events[3], label="attack")
    original, _labels = _matrix(events)
    flipped = [
        replace(event, label="attack" if event.label == "benign" else "benign")
        for event in events
    ]
    changed, _labels = _matrix(flipped)
    assert np.array_equal(original, changed)
    assert original.shape[1] == len(FEATURE_NAMES)


def test_feature_contract() -> None:
    row = feature_row(1, 2, 3, 0, 1)
    assert tuple(row) == FEATURE_NAMES


def test_feature_contract_drift(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("siem_lab.ml.FEATURE_NAMES", ("other",))
    with pytest.raises(RuntimeError, match="feature contract"):
        feature_row(1, 2, 3, 0, 1)


def test_compare_on_the_labeled_stream() -> None:
    events = generate_labeled(3000)
    engine = RuleEngine()
    engine.process(events)
    result = compare(events, engine=engine)
    body = result.as_dict()
    assert body["score_is_probability"] is False
    assert body["score_kind"] == "decision_function"
    assert result.served_detector in {"rules", "isolation-forest"}
    assert result.train_rows == 2100
    assert result.test_rows == 900
    assert result.test_attacks > 0
    for name in ("precision", "recall", "false_positive_rate"):
        assert name in result.rules
        assert name in result.model
    assert result.model_flagged_test_ids == tuple(body["model_flagged_test_ids"])


def test_compare_builds_its_own_rule_engine() -> None:
    events = [make_event(index, label="benign") for index in range(10)]
    events[1] = replace(events[1], label="attack")
    events[8] = replace(events[8], label="attack")
    result = compare(events)
    assert result.train_rows == 7
    assert result.test_rows == 3


def test_missing_class_and_empty_split() -> None:
    benign = [make_event(index, label="benign") for index in range(10)]
    with pytest.raises(RuntimeError, match="missing a class"):
        compare(benign)
    with pytest.raises(RuntimeError, match="split is empty"):
        compare([])


def test_metric_denominators() -> None:
    zeros = _metrics(np.asarray([False]), np.asarray([False]))
    assert zeros["precision"] == 0.0
    assert zeros["recall"] == 0.0
    attacks = _metrics(np.asarray([True, True]), np.asarray([True, False]))
    assert attacks["false_positive_rate"] == 0.0

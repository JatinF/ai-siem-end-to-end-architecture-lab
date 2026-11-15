from siem_lab.decision import (
    ANOMALY_PERCENTILE,
    FPR_TOLERANCE,
    N_ESTIMATORS,
    PRECISION_FLOOR_DELTA,
    RANDOM_STATE,
    RECALL_FLOOR_DELTA,
    TRAIN_FRACTION,
    choose_detector,
)

RULES = {"precision": 0.5, "recall": 0.5, "false_positive_rate": 0.1}


def test_frozen_constants() -> None:
    assert PRECISION_FLOOR_DELTA == 0.0
    assert RECALL_FLOOR_DELTA == 0.0
    assert FPR_TOLERANCE == 0.02
    assert ANOMALY_PERCENTILE == 5.0
    assert TRAIN_FRACTION == 0.7
    assert RANDOM_STATE == 17
    assert N_ESTIMATORS == 50


def test_equal_metrics_select_the_model() -> None:
    assert choose_detector(RULES, dict(RULES)) == "isolation-forest"


def test_worse_precision_or_recall_keeps_rules() -> None:
    low_precision = dict(RULES)
    low_precision["precision"] = 0.49
    assert choose_detector(RULES, low_precision) == "rules"
    low_recall = dict(RULES)
    low_recall["recall"] = 0.49
    assert choose_detector(RULES, low_recall) == "rules"


def test_false_positive_tolerance_is_inclusive() -> None:
    at_cap = dict(RULES)
    at_cap["false_positive_rate"] = 0.12
    assert choose_detector(RULES, at_cap) == "isolation-forest"
    over = dict(RULES)
    over["false_positive_rate"] = 0.1200001
    assert choose_detector(RULES, over) == "rules"

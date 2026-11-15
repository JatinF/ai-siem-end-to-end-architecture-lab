"""Frozen comparison between rules and the anomaly model.

These constants were chosen before the measured scores. Do not edit them
to change which detector the report selects.
"""

from __future__ import annotations

PRECISION_FLOOR_DELTA = 0.0
RECALL_FLOOR_DELTA = 0.0
FPR_TOLERANCE = 0.02
ANOMALY_PERCENTILE = 5.0
TRAIN_FRACTION = 0.7
RANDOM_STATE = 17
N_ESTIMATORS = 50


def choose_detector(rules: dict[str, float], model: dict[str, float]) -> str:
    """Select the model only when it is not worse on the frozen bars."""
    precise = model["precision"] >= rules["precision"] + PRECISION_FLOOR_DELTA
    recalls = model["recall"] >= rules["recall"] + RECALL_FLOOR_DELTA
    false_positives = model["false_positive_rate"] <= rules["false_positive_rate"] + FPR_TOLERANCE
    if precise and recalls and false_positives:
        return "isolation-forest"
    return "rules"

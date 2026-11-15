"""Validation-set detector study. This does not edit the published seed-17 choice.

The grid and the accept rule below were written before benchmarks/selection-seed-29.json
existed. Do not change them after reading that file. decision.py stays frozen.
The seed-17 test slice is not an input to selection.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from siem_lab.decision import FPR_TOLERANCE, N_ESTIMATORS, RANDOM_STATE
from siem_lab.events import SEED, generate_labeled
from siem_lab.ml import compare
from siem_lab.models import FEATURE_NAMES, Event
from siem_lab.rules import RuleEngine

SELECTION_SEED = 29
SELECTION_ROWS = 3000
DATASET = "siem-v1-seed-29"
TRAIN_FRACTION = 0.6
VAL_END_FRACTION = 0.8
PRODUCTION_PRECISION = 0.9
PRODUCTION_RECALL = 0.5
PRODUCTION_FPR = 0.01
BURST_FEATURES = ("failure", "src_prior_count")
CANDIDATE_GRID = (
    ("rules", "rules", 0.0, "base"),
    ("forest-p1-base", "forest", 1.0, "base"),
    ("forest-p5-base", "forest", 5.0, "base"),
    ("forest-p10-base", "forest", 10.0, "base"),
    ("forest-p1-burst", "forest", 1.0, "burst"),
    ("forest-p5-burst", "forest", 5.0, "burst"),
    ("forest-p10-burst", "forest", 10.0, "burst"),
)


def evaluate_selection() -> dict[str, object]:
    events = generate_labeled(SELECTION_ROWS, seed=SELECTION_SEED)
    train_end = int(len(events) * TRAIN_FRACTION)
    val_end = int(len(events) * VAL_END_FRACTION)
    validation: list[dict[str, object]] = []
    for name, kind, percentile, features in CANDIDATE_GRID:
        if kind == "rules":
            metrics = _slice_metrics(events, _rule_flags(events), train_end, val_end)
            validation.append({"name": name, "kind": kind, "features": features, **metrics})
            continue
        scored = _forest_metrics(events, features, percentile, train_end, train_end, val_end)
        validation.append(
            {
                "name": name,
                "kind": kind,
                "features": features,
                "percentile": percentile,
                **scored,
            }
        )
    rules = next(row for row in validation if row["name"] == "rules")
    selected = _select(validation, rules)
    selected_test = _score_slice(events, selected, val_end, len(events), train_end)
    rules_test = _slice_metrics(events, _rule_flags(events), val_end, len(events))
    acceptable, reason = _production_decision(str(selected["name"]), selected, selected_test)
    locked = compare(generate_labeled(SELECTION_ROWS, seed=SEED))
    return {
        "dataset": DATASET,
        "seed": SELECTION_SEED,
        "rows": SELECTION_ROWS,
        "train_end": train_end,
        "validation_end": val_end,
        "test_rows": len(events) - val_end,
        "selection_rule": (
            "On the validation slice, keep a forest candidate only when its precision is "
            "at least the rules precision, its recall is at least the rules recall, and its "
            "false-positive rate is at most the rules false-positive rate plus "
            f"{FPR_TOLERANCE}. Among eligible candidates, choose the highest recall, then "
            "the highest precision, then the lowest false-positive rate, then the name. "
            "The test slice is scored once after that choice and cannot replace it."
        ),
        "production_rule": (
            "A production alerting threshold requires validation precision >= "
            f"{PRODUCTION_PRECISION}, recall >= {PRODUCTION_RECALL}, and false-positive "
            f"rate <= {PRODUCTION_FPR}. The same bar is applied once to the held-out "
            "test of the already chosen candidate. A miss on either slice rejects the "
            "threshold and does not select a replacement."
        ),
        "candidates_validation": validation,
        "selected": selected["name"],
        "selected_validation": selected,
        "selected_test": selected_test,
        "rules_test": rules_test,
        "production_alerting_threshold_acceptable": acceptable,
        "production_reason": reason,
        "locked_seed17_not_used_for_selection": {
            "dataset": "siem-v1-seed-17",
            "used_for_selection": False,
            "decision_py_edited": False,
            "served_detector": locked.served_detector,
            "threshold": locked.threshold,
            "rules_precision": locked.rules["precision"],
            "rules_recall": locked.rules["recall"],
            "rules_false_positive_rate": locked.rules["false_positive_rate"],
            "isolation_forest_precision": locked.model["precision"],
            "isolation_forest_recall": locked.model["recall"],
            "isolation_forest_false_positive_rate": locked.model["false_positive_rate"],
        },
    }


def write_selection(path: Path) -> None:
    payload = json.loads(json.dumps(evaluate_selection()))
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _select(rows: list[dict[str, object]], rules: dict[str, object]) -> dict[str, object]:
    eligible = [rules]
    for row in rows:
        if row["kind"] != "forest":
            continue
        precise = _num(row["precision"]) >= _num(rules["precision"])
        recalls = _num(row["recall"]) >= _num(rules["recall"])
        false_positives = _num(row["false_positive_rate"]) <= (
            _num(rules["false_positive_rate"]) + FPR_TOLERANCE
        )
        if precise and recalls and false_positives:
            eligible.append(row)
    eligible.sort(
        key=lambda row: (
            -_num(row["recall"]),
            -_num(row["precision"]),
            _num(row["false_positive_rate"]),
            str(row["name"]),
        )
    )
    return eligible[0]


def _num(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise RuntimeError("expected a number")
    return float(value)


def _production_decision(
    name: str,
    validation: dict[str, object],
    test: dict[str, object],
) -> tuple[bool, str]:
    val_ok, val_reason = _bar(name, validation, "validation")
    if not val_ok:
        return False, val_reason + " The test slice was not used to change the candidate."
    test_ok, test_reason = _bar(name, test, "test")
    if not test_ok:
        return (
            False,
            "Validation met the production alerting bar. The held-out test did not, so the "
            f"threshold is not acceptable. {test_reason} The candidate was not replaced.",
        )
    return True, (
        f"{name} meets the production alerting bar on validation and on the held-out test."
    )


def _bar(name: str, metrics: dict[str, object], slice_name: str) -> tuple[bool, str]:
    failures: list[str] = []
    precision = _num(metrics["precision"])
    recall = _num(metrics["recall"])
    false_positive_rate = _num(metrics["false_positive_rate"])
    if precision < PRODUCTION_PRECISION:
        failures.append(f"precision {precision} is below {PRODUCTION_PRECISION}")
    if recall < PRODUCTION_RECALL:
        failures.append(f"recall {recall} is below {PRODUCTION_RECALL}")
    if false_positive_rate > PRODUCTION_FPR:
        failures.append(
            f"false_positive_rate {false_positive_rate} is above {PRODUCTION_FPR}"
        )
    if not failures:
        return True, (
            f"{name} meets the production alerting bar on the {slice_name} slice."
        )
    detail = "; ".join(failures)
    return False, (
        f"{name} is not an acceptable production alerting threshold on the {slice_name} "
        f"slice: {detail}."
    )


def _score_slice(
    events: list[Event],
    selected: dict[str, object],
    start: int,
    end: int,
    train_end: int,
) -> dict[str, object]:
    if selected["kind"] == "rules":
        return _slice_metrics(events, _rule_flags(events), start, end)
    return _forest_metrics(
        events,
        str(selected["features"]),
        _num(selected["percentile"]),
        train_end,
        start,
        end,
    )


def _forest_metrics(
    events: list[Event],
    feature_set: str,
    percentile: float,
    train_end: int,
    start: int,
    end: int,
) -> dict[str, object]:
    matrix, labels = _matrix(events, feature_set)
    scaler = StandardScaler()
    train_x = scaler.fit_transform(matrix[:train_end])
    forest = IsolationForest(
        n_estimators=N_ESTIMATORS,
        random_state=RANDOM_STATE,
        n_jobs=1,
    )
    forest.fit(train_x)
    train_scores = np.asarray(forest.decision_function(train_x), dtype=np.float64)
    threshold = float(np.percentile(train_scores, percentile))
    eval_x = scaler.transform(matrix[start:end])
    scores = np.asarray(forest.decision_function(eval_x), dtype=np.float64)
    predicted = scores <= threshold
    metrics = _counts(labels[start:end] == 1, predicted)
    metrics["threshold"] = threshold
    return metrics


def _slice_metrics(
    events: list[Event],
    flagged: dict[str, bool],
    start: int,
    end: int,
) -> dict[str, object]:
    truth = np.asarray([event.label == "attack" for event in events[start:end]], dtype=bool)
    predicted = np.asarray([flagged[event.event_id] for event in events[start:end]], dtype=bool)
    return _counts(truth, predicted)


def _rule_flags(events: list[Event]) -> dict[str, bool]:
    engine = RuleEngine()
    engine.process(events)
    flagged = {event.event_id: False for event in events}
    for finding in engine.state.findings:
        for event_id in finding.evidence_event_ids:
            if event_id in flagged:
                flagged[event_id] = True
    return flagged


def _counts(truth: np.ndarray, predicted: np.ndarray) -> dict[str, object]:
    true_positive = int(np.sum(truth & predicted))
    false_positive = int(np.sum(~truth & predicted))
    false_negative = int(np.sum(truth & ~predicted))
    true_negative = int(np.sum(~truth & ~predicted))
    precision_denom = true_positive + false_positive
    recall_denom = true_positive + false_negative
    negative_denom = false_positive + true_negative
    return {
        "precision": true_positive / precision_denom if precision_denom else 0.0,
        "recall": true_positive / recall_denom if recall_denom else 0.0,
        "false_positive_rate": false_positive / negative_denom if negative_denom else 0.0,
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "true_negative": true_negative,
    }


def _matrix(events: list[Event], feature_set: str) -> tuple[np.ndarray, np.ndarray]:
    names = FEATURE_NAMES if feature_set == "base" else FEATURE_NAMES + BURST_FEATURES
    if feature_set not in {"base", "burst"}:
        raise RuntimeError("unknown feature set")
    failures: dict[str, list[int]] = {}
    sources: dict[str, list[tuple[int, str]]] = {}
    devices_seen: set[str] = set()
    rows: list[list[float]] = []
    labels: list[int] = []
    for event in events:
        _prune(failures, sources, event.epoch)
        prior = failures.get(event.user, [])
        source_rows = sources.get(event.src_ip, [])
        distinct = len({user for _epoch, user in source_rows})
        hour = int(event.timestamp[11:13])
        privilege = 1 if event.action == "privilege_change" else 0
        new_device = 0 if event.device in devices_seen else 1
        values = [
            float(len(prior)),
            float(distinct),
            float(hour),
            float(privilege),
            float(new_device),
        ]
        if feature_set == "burst":
            failure = 1.0 if event.outcome == "failure" else 0.0
            values.extend([failure, float(len(source_rows))])
        if len(values) != len(names):
            raise RuntimeError("feature contract drifted")
        rows.append(values)
        labels.append(1 if event.label == "attack" else 0)
        devices_seen.add(event.device)
        if event.action == "login" and event.outcome == "failure":
            failures.setdefault(event.user, []).append(event.epoch)
            sources.setdefault(event.src_ip, []).append((event.epoch, event.user))
    return np.asarray(rows, dtype=np.float64), np.asarray(labels, dtype=np.int64)


def _prune(
    failures: dict[str, list[int]],
    sources: dict[str, list[tuple[int, str]]],
    epoch: int,
) -> None:
    for user, times in list(failures.items()):
        kept_times = [item for item in times if epoch - item <= 600]
        if kept_times:
            failures[user] = kept_times
        else:
            del failures[user]
    for src_ip, rows in list(sources.items()):
        kept_rows = [row for row in rows if epoch - row[0] <= 600]
        if kept_rows:
            sources[src_ip] = kept_rows
        else:
            del sources[src_ip]


if __name__ == "__main__":
    destination = Path("benchmarks/selection-seed-29.json")
    write_selection(destination)
    print(destination)

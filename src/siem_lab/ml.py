"""Isolation Forest scored against labels. The score is not a probability."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from siem_lab.decision import (
    ANOMALY_PERCENTILE,
    N_ESTIMATORS,
    RANDOM_STATE,
    TRAIN_FRACTION,
    choose_detector,
)
from siem_lab.models import FEATURE_NAMES, Event
from siem_lab.rules import RuleEngine


@dataclass
class Comparison:
    rules: dict[str, float]
    model: dict[str, float]
    served_detector: str
    threshold: float
    train_rows: int
    test_rows: int
    test_attacks: int
    model_flagged_test_ids: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "rules": self.rules,
            "isolation_forest": self.model,
            "served_detector": self.served_detector,
            "threshold": self.threshold,
            "threshold_rule": f"train decision_function percentile {ANOMALY_PERCENTILE}",
            "train_rows": self.train_rows,
            "test_rows": self.test_rows,
            "test_attacks": self.test_attacks,
            "model_flagged_test_count": len(self.model_flagged_test_ids),
            "model_flagged_test_ids": list(self.model_flagged_test_ids),
            "score_kind": "decision_function",
            "score_is_probability": False,
        }


def compare(events: list[Event], engine: RuleEngine | None = None) -> Comparison:
    features, labels = _matrix(events)
    cut = int(len(events) * TRAIN_FRACTION)
    if cut <= 0 or cut >= len(events):
        raise RuntimeError("split is empty")
    y_test = labels[cut:]
    if len(set(y_test.tolist())) < 2 or len(set(labels[:cut].tolist())) < 2:
        raise RuntimeError("split is missing a class")
    scaler = StandardScaler()
    train_x = scaler.fit_transform(features[:cut])
    test_x = scaler.transform(features[cut:])
    forest = IsolationForest(
        n_estimators=N_ESTIMATORS,
        random_state=RANDOM_STATE,
        n_jobs=1,
    )
    forest.fit(train_x)
    train_scores = np.asarray(forest.decision_function(train_x), dtype=np.float64)
    test_scores = np.asarray(forest.decision_function(test_x), dtype=np.float64)
    threshold = float(np.percentile(train_scores, ANOMALY_PERCENTILE))
    predicted = test_scores <= threshold
    model_metrics = _metrics(y_test == 1, predicted)
    rules = engine or RuleEngine()
    if engine is None:
        rules.process(events)
    flagged = _rule_flags(events, rules)
    rule_pred = np.asarray([flagged[event.event_id] for event in events[cut:]], dtype=bool)
    rule_metrics = _metrics(y_test == 1, rule_pred)
    flagged_ids = [
        event.event_id
        for event, flag in zip(events[cut:], predicted.tolist(), strict=True)
        if bool(flag)
    ]
    return Comparison(
        rules=rule_metrics,
        model=model_metrics,
        served_detector=choose_detector(rule_metrics, model_metrics),
        threshold=threshold,
        train_rows=cut,
        test_rows=len(events) - cut,
        test_attacks=int(np.sum(y_test == 1)),
        model_flagged_test_ids=tuple(flagged_ids),
    )


def feature_row(
    failed_prior: int,
    distinct_users: int,
    hour: int,
    privilege: int,
    new_device: int,
) -> dict[str, float]:
    row = {
        "failed_prior": float(failed_prior),
        "distinct_users_from_ip": float(distinct_users),
        "hour": float(hour),
        "privilege": float(privilege),
        "new_device": float(new_device),
    }
    if tuple(row) != FEATURE_NAMES:
        raise RuntimeError("feature contract drifted")
    return row


def _matrix(events: list[Event]) -> tuple[np.ndarray, np.ndarray]:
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
        values = feature_row(len(prior), distinct, hour, privilege, new_device)
        rows.append([values[name] for name in FEATURE_NAMES])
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


def _rule_flags(events: list[Event], engine: RuleEngine) -> dict[str, bool]:
    flagged = {event.event_id: False for event in events}
    for finding in engine.state.findings:
        for event_id in finding.evidence_event_ids:
            if event_id in flagged:
                flagged[event_id] = True
    return flagged


def _metrics(truth: np.ndarray, predicted: np.ndarray) -> dict[str, float]:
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
        "true_positive": float(true_positive),
        "false_positive": float(false_positive),
        "false_negative": float(false_negative),
        "true_negative": float(true_negative),
    }

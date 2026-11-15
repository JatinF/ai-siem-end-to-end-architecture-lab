"""Deterministic detections. Thresholds are the YAML contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from siem_lab.models import Event, Finding

WINDOW = 600


@dataclass
class RuleState:
    offset: int = 0
    failures: dict[str, list[int]] = field(default_factory=dict)
    sources: dict[str, list[tuple[int, str, str]]] = field(default_factory=dict)
    keys: set[str] = field(default_factory=set)
    findings: list[Finding] = field(default_factory=list)


class RuleEngine:
    def __init__(self, spray_users: int = 5, prior_failures: int = 3) -> None:
        self.spray_users = spray_users
        self.prior_failures = prior_failures
        self.state = RuleState()
        self._saved: RuleState | None = None

    def process(self, events: list[Event], end: int | None = None) -> None:
        stop = len(events) if end is None else end
        while self.state.offset < stop:
            self._one(events[self.state.offset])
            self.state.offset += 1

    def save(self) -> None:
        self._saved = _copy_state(self.state)

    def has_checkpoint(self) -> bool:
        return self._saved is not None

    def crash_and_restore(self) -> None:
        if self._saved is None:
            raise RuntimeError("no checkpoint")
        saved = self._saved
        self.state.offset = saved.offset
        self.state.failures = {key: list(value) for key, value in saved.failures.items()}
        self.state.sources = {key: list(value) for key, value in saved.sources.items()}
        self.state.keys = set(saved.keys)
        self.state.findings = [
            item for item in self.state.findings if item.end_offset <= saved.offset
        ]

    def _one(self, event: Event) -> None:
        self._prune(event.epoch)
        if event.action == "privilege_change" and event.outcome == "success":
            self._emit(
                event,
                "privilege_change",
                (event.event_id,),
                f"Privilege change for {event.user} succeeded.",
            )
        if event.action == "login" and event.outcome == "failure":
            self.state.failures.setdefault(event.user, []).append(event.epoch)
            bucket = self.state.sources.setdefault(event.src_ip, [])
            bucket.append((event.epoch, event.user, event.event_id))
            users = {user for _epoch, user, _event_id in bucket}
            if len(users) >= self.spray_users:
                evidence = tuple(item[2] for item in bucket)
                self._emit(
                    event,
                    "password_spray",
                    evidence,
                    f"{len(users)} accounts failed from {event.src_ip}.",
                    key=f"password_spray:{event.src_ip}:{bucket[0][0]}",
                )
        if event.action == "login" and event.outcome == "success":
            prior = self.state.failures.get(event.user, [])
            if len(prior) >= self.prior_failures:
                self._emit(
                    event,
                    "suspicious_login",
                    (event.event_id,),
                    f"{event.user} succeeded after {len(prior)} failures.",
                )

    def _prune(self, epoch: int) -> None:
        for user, times in list(self.state.failures.items()):
            kept_times = [item for item in times if epoch - item <= WINDOW]
            if kept_times:
                self.state.failures[user] = kept_times
            else:
                del self.state.failures[user]
        for src_ip, rows in list(self.state.sources.items()):
            kept_rows = [row for row in rows if epoch - row[0] <= WINDOW]
            if kept_rows:
                self.state.sources[src_ip] = kept_rows
            else:
                del self.state.sources[src_ip]

    def _emit(
        self,
        event: Event,
        rule_id: str,
        evidence: tuple[str, ...],
        summary: str,
        key: str | None = None,
    ) -> None:
        dedupe = key or f"{rule_id}:{event.event_id}"
        if dedupe in self.state.keys:
            return
        self.state.keys.add(dedupe)
        finding = Finding(
            finding_id=f"SYN-FIND-{rule_id}-{len(self.state.findings) + 1:04d}",
            tenant_id=event.tenant_id,
            detector="rules",
            rule_id=rule_id,
            evidence_event_ids=evidence,
            start=event.timestamp,
            end=event.timestamp,
            end_offset=self.state.offset + 1,
            summary=summary,
            score=None,
            score_kind="rule",
        )
        self.state.findings.append(finding)


def load_thresholds(path: str) -> tuple[int, int]:
    loaded = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError("rules")
    return int(loaded["threshold_distinct_users"]), int(loaded["min_prior_failures"])


def load_rule_directory(path: str) -> tuple[int, int]:
    """Read the shipped YAML pack. Missing threshold keys are an error."""
    spray: int | None = None
    prior: int | None = None
    files = sorted(Path(path).glob("*.yaml"))
    if not files:
        raise ValueError("rules")
    for file in files:
        loaded = yaml.safe_load(file.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("rules")
        if "threshold_distinct_users" in loaded:
            spray = int(loaded["threshold_distinct_users"])
        if "min_prior_failures" in loaded:
            prior = int(loaded["min_prior_failures"])
    if spray is None or prior is None:
        raise ValueError("rules")
    return spray, prior


def _copy_state(state: RuleState) -> RuleState:
    return RuleState(
        offset=state.offset,
        failures={key: list(value) for key, value in state.failures.items()},
        sources={key: list(value) for key, value in state.sources.items()},
        keys=set(state.keys),
        findings=list(state.findings),
    )

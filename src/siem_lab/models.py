"""Security event and finding records. The label is not a detection feature."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Event:
    event_id: str
    tenant_id: str
    timestamp: str
    epoch: int
    category: str
    action: str
    outcome: str
    user: str
    device: str
    src_ip: str
    dest_ip: str
    asset_id: str
    label: str

    def as_dict(self) -> dict[str, object]:
        return {
            "event_id": self.event_id,
            "tenant_id": self.tenant_id,
            "timestamp": self.timestamp,
            "epoch": self.epoch,
            "category": self.category,
            "action": self.action,
            "outcome": self.outcome,
            "user": self.user,
            "device": self.device,
            "src_ip": self.src_ip,
            "dest_ip": self.dest_ip,
            "asset_id": self.asset_id,
            "label": self.label,
        }


FEATURE_NAMES = (
    "failed_prior",
    "distinct_users_from_ip",
    "hour",
    "privilege",
    "new_device",
)


@dataclass(frozen=True)
class Finding:
    finding_id: str
    tenant_id: str
    detector: str
    rule_id: str | None
    evidence_event_ids: tuple[str, ...]
    start: str
    end: str
    end_offset: int
    summary: str
    score: float | None
    score_kind: str

    def as_dict(self) -> dict[str, object]:
        return {
            "finding_id": self.finding_id,
            "tenant_id": self.tenant_id,
            "detector": self.detector,
            "rule_id": self.rule_id,
            "evidence_event_ids": list(self.evidence_event_ids),
            "start": self.start,
            "end": self.end,
            "summary": self.summary,
            "score": self.score,
            "score_kind": self.score_kind,
            "end_offset": self.end_offset,
        }

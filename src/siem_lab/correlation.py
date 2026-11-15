"""Group findings that share a source address or several evidence events."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from siem_lab.models import Event, Finding


@dataclass(frozen=True)
class Correlation:
    correlation_id: str
    tenant_id: str
    src_ip: str
    finding_ids: tuple[str, ...]
    evidence_event_ids: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "correlation_id": self.correlation_id,
            "tenant_id": self.tenant_id,
            "src_ip": self.src_ip,
            "finding_ids": list(self.finding_ids),
            "evidence_event_ids": list(self.evidence_event_ids),
        }


def correlate(
    findings: list[Finding],
    events_by_id: Mapping[str, Event],
) -> list[Correlation]:
    groups: dict[tuple[str, str], list[Finding]] = {}
    for finding in findings:
        src_ip = _src_ip(finding, events_by_id)
        groups.setdefault((finding.tenant_id, src_ip), []).append(finding)
    results: list[Correlation] = []
    for index, ((tenant_id, src_ip), grouped) in enumerate(sorted(groups.items()), start=1):
        evidence = _evidence(grouped)
        if len(grouped) < 2 and len(evidence) < 2:
            continue
        results.append(
            Correlation(
                correlation_id=f"SYN-CORR-{index:04d}",
                tenant_id=tenant_id,
                src_ip=src_ip,
                finding_ids=tuple(item.finding_id for item in grouped),
                evidence_event_ids=evidence,
            )
        )
    return results


def _src_ip(finding: Finding, events_by_id: Mapping[str, Event]) -> str:
    for event_id in finding.evidence_event_ids:
        event = events_by_id.get(event_id)
        if event is not None:
            return event.src_ip
    return "unknown"


def _evidence(grouped: list[Finding]) -> tuple[str, ...]:
    evidence: list[str] = []
    for finding in grouped:
        for event_id in finding.evidence_event_ids:
            if event_id not in evidence:
                evidence.append(event_id)
    return tuple(evidence)

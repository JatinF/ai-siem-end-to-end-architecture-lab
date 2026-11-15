"""In-process pipeline. Kafka, Flink, and OpenSearch are not started here."""

from __future__ import annotations

import time

from siem_lab.cases import CaseBook
from siem_lab.correlation import Correlation, correlate
from siem_lab.enrich import enrich
from siem_lab.index import EventIndex
from siem_lab.log import EventLog
from siem_lab.metrics import Instruments
from siem_lab.models import Event
from siem_lab.rules import RuleEngine


class Lab:
    def __init__(self, engine: RuleEngine | None = None) -> None:
        self.log = EventLog()
        self.index = EventIndex()
        self.engine = engine if engine is not None else RuleEngine()
        self.cases = CaseBook()
        self.instruments = Instruments()
        self.checkpoint_offset: int | None = None

    def ingest(self, events: list[Event]) -> int:
        accepted = 0
        for event in events:
            enriched = enrich(event)
            duplicates = self.log.duplicates
            dead = len(self.log.dead_letters)
            if self.log.append(enriched):
                self.index.add(enriched)
                accepted += 1
                self.instruments.accepted.inc()
            elif self.log.duplicates > duplicates:
                self.instruments.duplicates.inc()
            elif len(self.log.dead_letters) > dead:
                self.instruments.dead_letters.inc()
        self._detect()
        self._set_lag()
        return accepted

    def checkpoint(self) -> int:
        self.engine.save()
        self.checkpoint_offset = self.engine.state.offset
        self._set_lag()
        return self.checkpoint_offset

    def recover(self) -> int:
        if not self.engine.has_checkpoint() or self.checkpoint_offset is None:
            raise RuntimeError("no checkpoint")
        offset = self.checkpoint_offset
        self.engine.crash_and_restore()
        removed = self.cases.drop_after(offset)
        self.instruments.recoveries.inc()
        self._detect()
        self._set_lag()
        return removed

    def rebuild_index(self) -> None:
        self.index = EventIndex()
        self.index.add_many(self.log.replay(0))

    def correlations(self, tenant_id: str) -> list[Correlation]:
        by_id = {event.event_id: event for event in self.log.events}
        findings = [
            item for item in self.cases.findings.values() if item.tenant_id == tenant_id
        ]
        return [item for item in correlate(findings, by_id) if item.tenant_id == tenant_id]

    def _detect(self) -> None:
        started = time.perf_counter()
        known = set(self.cases.findings)
        self.engine.process(self.log.events)
        by_id = {event.event_id: event for event in self.log.events}
        for finding in self.engine.state.findings:
            if finding.finding_id in known:
                continue
            evidence = [by_id[item] for item in finding.evidence_event_ids if item in by_id]
            self.cases.publish(finding, evidence)
            self.instruments.findings.inc()
        self.instruments.detection_latency.observe(time.perf_counter() - started)

    def _set_lag(self) -> None:
        saved = 0 if self.checkpoint_offset is None else self.checkpoint_offset
        self.instruments.processing_lag.set(max(0, len(self.log.events) - saved))

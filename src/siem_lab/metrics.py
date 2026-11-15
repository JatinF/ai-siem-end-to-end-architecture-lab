"""Prometheus instruments on a private registry. No server is started."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter


class Instruments:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.accepted = Counter(
            "siem_events_accepted_total",
            "Events appended to the in-process log.",
            registry=self.registry,
        )
        self.duplicates = Counter(
            "siem_events_duplicated_total",
            "Events dropped because the event id was already in the log.",
            registry=self.registry,
        )
        self.dead_letters = Counter(
            "siem_events_dead_lettered_total",
            "Events rejected by schema validation.",
            registry=self.registry,
        )
        self.findings = Counter(
            "siem_findings_total",
            "Findings published to the case book.",
            registry=self.registry,
        )
        self.search_unavailable = Counter(
            "siem_search_unavailable_total",
            "Search calls refused because the index was marked down.",
            registry=self.registry,
        )

"""Single-partition append-only log. A Kafka broker is not started."""

from __future__ import annotations

from siem_lab.models import Event
from siem_lab.schema import SchemaError, validate


class EventLog:
    def __init__(self) -> None:
        self.events: list[Event] = []
        self.duplicates = 0
        self.dead_letters: list[str] = []
        self._ids: set[str] = set()

    def append(self, event: Event) -> bool:
        try:
            validate(event.as_dict())
        except SchemaError as exc:
            self.dead_letters.append(str(exc))
            return False
        if event.event_id in self._ids:
            self.duplicates += 1
            return False
        self._ids.add(event.event_id)
        self.events.append(event)
        return True

    def append_many(self, events: list[Event]) -> int:
        accepted = 0
        for event in events:
            if self.append(event):
                accepted += 1
        return accepted

    def replay(self, offset: int = 0) -> list[Event]:
        if offset < 0 or offset > len(self.events):
            raise ValueError("offset")
        return list(self.events[offset:])

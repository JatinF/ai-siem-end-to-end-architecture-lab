"""In-process postings index. An OpenSearch cluster is not started."""

from __future__ import annotations

import bisect

from siem_lab.models import Event


class SearchDown(Exception):
    pass


class EventIndex:
    def __init__(self) -> None:
        self.available = True
        self._by_user: dict[tuple[str, str], list[Event]] = {}
        self._by_device: dict[tuple[str, str], list[Event]] = {}
        self._by_ip: dict[tuple[str, str], list[Event]] = {}
        self._epochs: list[int] = []
        self._events: list[Event] = []

    def add(self, event: Event) -> None:
        self._by_user.setdefault((event.tenant_id, event.user), []).append(event)
        self._by_device.setdefault((event.tenant_id, event.device), []).append(event)
        self._by_ip.setdefault((event.tenant_id, event.src_ip), []).append(event)
        self._epochs.append(event.epoch)
        self._events.append(event)

    def add_many(self, events: list[Event]) -> None:
        for event in events:
            self.add(event)

    def search(
        self,
        tenant_id: str,
        *,
        user: str | None = None,
        device: str | None = None,
        src_ip: str | None = None,
        start: int | None = None,
        end: int | None = None,
    ) -> list[Event]:
        if not self.available:
            raise SearchDown()
        if user is not None:
            rows = list(self._by_user.get((tenant_id, user), []))
        elif device is not None:
            rows = list(self._by_device.get((tenant_id, device), []))
        elif src_ip is not None:
            rows = list(self._by_ip.get((tenant_id, src_ip), []))
        else:
            rows = self._slice_time(start, end)
            rows = [row for row in rows if row.tenant_id == tenant_id]
        if user is not None or device is not None or src_ip is not None:
            rows = [row for row in rows if _in_range(row.epoch, start, end)]
        return rows

    def _slice_time(self, start: int | None, end: int | None) -> list[Event]:
        left = 0 if start is None else bisect.bisect_left(self._epochs, start)
        right = len(self._events) if end is None else bisect.bisect_right(self._epochs, end)
        return list(self._events[left:right])


def _in_range(epoch: int, start: int | None, end: int | None) -> bool:
    if start is not None and epoch < start:
        return False
    if end is not None and epoch > end:
        return False
    return True

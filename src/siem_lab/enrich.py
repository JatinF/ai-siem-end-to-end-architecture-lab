"""Ingest-time asset enrichment. The catalog overwrites a producer asset id."""

from __future__ import annotations

from dataclasses import replace

from siem_lab.catalog import asset_for
from siem_lab.models import Event


def enrich(event: Event) -> Event:
    return replace(event, asset_id=asset_for(event.device))

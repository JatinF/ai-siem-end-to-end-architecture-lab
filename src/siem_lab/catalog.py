"""Ingest-time asset lookup. Unknown devices stay uncatalogued."""

from __future__ import annotations

UNCATALOGUED = "SYN-ASSET-UNCATALOGUED"


def asset_for(device: str) -> str:
    if not device.startswith("SYN-DEV-"):
        return UNCATALOGUED
    suffix = device.removeprefix("SYN-DEV-")
    if not suffix.isdigit():
        return UNCATALOGUED
    return f"SYN-ASSET-{suffix}"

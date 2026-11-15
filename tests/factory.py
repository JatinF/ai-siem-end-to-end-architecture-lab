"""Small event builder for tests. The labeled generator stays at 3,000 rows."""

from __future__ import annotations

from siem_lab.models import Event

ORIGIN_EPOCH = 1_767_225_600


def make_event(index: int, **overrides: object) -> Event:
    payload: dict[str, object] = {
        "event_id": f"SYN-EVT-{index:06d}",
        "tenant_id": "SYN-TENANT-LANTERN",
        "timestamp": "2026-01-01T00:00:00Z",
        "epoch": ORIGIN_EPOCH + index * 30,
        "category": "auth",
        "action": "login",
        "outcome": "success",
        "user": "SYN-USER-0001",
        "device": f"SYN-DEV-{index:04d}",
        "src_ip": "10.1.0.1",
        "dest_ip": "10.0.0.10",
        "asset_id": "SYN-ASSET-UNCATALOGUED",
        "label": "benign",
    }
    payload.update(overrides)
    return Event(
        event_id=str(payload["event_id"]),
        tenant_id=str(payload["tenant_id"]),
        timestamp=str(payload["timestamp"]),
        epoch=int(payload["epoch"]),  # type: ignore[arg-type]
        category=str(payload["category"]),
        action=str(payload["action"]),
        outcome=str(payload["outcome"]),
        user=str(payload["user"]),
        device=str(payload["device"]),
        src_ip=str(payload["src_ip"]),
        dest_ip=str(payload["dest_ip"]),
        asset_id=str(payload["asset_id"]),
        label=str(payload["label"]),
    )

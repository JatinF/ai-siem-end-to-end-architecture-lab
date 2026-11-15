"""Deterministic synthetic security events. Labels are outcomes, not inputs."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from siem_lab.catalog import asset_for
from siem_lab.models import Event

SEED = 17
TENANT = "SYN-TENANT-LANTERN"
OTHER_TENANT = "SYN-TENANT-OTHER"
NOTICE = "SYNTHETIC_SIEM_NOT_A_PRODUCTION_SYSTEM"
DATASET = "siem-v1-seed-17"
ORIGIN = datetime(2026, 1, 1, tzinfo=UTC)


def mix(left: int, right: int, seed: int = SEED) -> int:
    value = ((left + seed) * 0x9E3779B1) ^ (right * 0x85EBCA77)
    value &= 0xFFFFFFFF
    value ^= value >> 16
    return value


def _stamp(index: int) -> tuple[str, int]:
    moment = ORIGIN + timedelta(seconds=index * 30)
    epoch = int(moment.timestamp())
    text = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    return text, epoch


def _event(
    index: int,
    *,
    action: str,
    outcome: str,
    user: str,
    device: str,
    src_ip: str,
    label: str,
    category: str = "auth",
) -> Event:
    timestamp, epoch = _stamp(index)
    return Event(
        event_id=f"SYN-EVT-{index:06d}",
        tenant_id=TENANT,
        timestamp=timestamp,
        epoch=epoch,
        category=category,
        action=action,
        outcome=outcome,
        user=user,
        device=device,
        src_ip=src_ip,
        dest_ip="10.0.0.10",
        asset_id=asset_for(device),
        label=label,
    )


def generate_labeled(count: int = 3000, seed: int = SEED) -> list[Event]:
    """Build a time-ordered labeled stream with attacks in both splits."""
    events = [
        _event(
            index,
            action="login",
            outcome="success",
            user=f"SYN-USER-{mix(index, 3, seed) % 400:04d}",
            device=f"SYN-DEV-{mix(index, 4, seed) % 80:04d}",
            src_ip=f"10.1.{mix(index, 5, seed) % 50}.{mix(index, 6, seed) % 200}",
            label="benign",
        )
        for index in range(count)
    ]
    _spray(events, 400, "10.9.0.8", "attack")
    _spray(events, 2300, "10.9.0.18", "attack")
    _burst(events, 700, "10.8.0.4", "benign")
    _burst(events, 2500, "10.8.0.14", "benign")
    _privilege(events, 900)
    _privilege(events, 2700)
    _subtle(events, 1100, "10.7.0.3")
    _subtle(events, 2800, "10.7.0.13")
    _suspicious(events, 1200, "SYN-USER-SUS-1", "10.6.0.2")
    _suspicious(events, 2600, "SYN-USER-SUS-2", "10.6.0.12")
    return events


def generate_load(count: int) -> list[Event]:
    """High-cardinality stream used only for throughput and query timing."""
    return [
        _event(
            index,
            action="login",
            outcome="success" if mix(index, 9) % 8 else "failure",
            user=f"SYN-USER-{mix(index, 1) % 20000:05d}",
            device=f"SYN-DEV-{mix(index, 2) % 5000:04d}",
            src_ip=f"10.{mix(index, 7) % 200}.{mix(index, 8) % 250}.{1 + (mix(index, 9) % 250)}",
            label="benign",
            category=("network", "endpoint", "cloud", "auth")[mix(index, 10) % 4],
        )
        for index in range(count)
    ]


def _spray(events: list[Event], start: int, src_ip: str, label: str) -> None:
    if start < 0 or start + 8 > len(events):
        return
    for offset in range(8):
        index = start + offset
        events[index] = _event(
            index,
            action="login",
            outcome="failure",
            user=f"SYN-USER-SPRAY-{start}-{offset}",
            device=f"SYN-DEV-{offset:04d}",
            src_ip=src_ip,
            label=label,
        )


def _burst(events: list[Event], start: int, src_ip: str, label: str) -> None:
    if start < 0 or start + 6 > len(events):
        return
    for offset in range(6):
        index = start + offset
        events[index] = _event(
            index,
            action="login",
            outcome="failure",
            user=f"SYN-USER-NAT-{start}-{offset}",
            device=f"SYN-DEV-{1000 + offset:04d}",
            src_ip=src_ip,
            label=label,
        )


def _privilege(events: list[Event], index: int) -> None:
    if index < 0 or index >= len(events):
        return
    events[index] = _event(
        index,
        action="privilege_change",
        outcome="success",
        user=f"SYN-USER-PRIV-{index}",
        device="SYN-DEV-0002",
        src_ip="10.4.0.9",
        label="attack",
        category="endpoint",
    )


def _subtle(events: list[Event], start: int, src_ip: str) -> None:
    if start < 0 or start + 4 > len(events):
        return
    for offset in range(4):
        index = start + offset
        events[index] = _event(
            index,
            action="login",
            outcome="failure",
            user=f"SYN-USER-SUB-{start}-{offset}",
            device=f"SYN-DEV-{2000 + offset:04d}",
            src_ip=src_ip,
            label="attack",
        )


def _suspicious(events: list[Event], start: int, user: str, src_ip: str) -> None:
    if start < 0 or start + 4 > len(events):
        return
    for offset in range(3):
        events[start + offset] = _event(
            start + offset,
            action="login",
            outcome="failure",
            user=user,
            device="SYN-DEV-0007",
            src_ip=src_ip,
            label="benign",
        )
    events[start + 3] = _event(
        start + 3,
        action="login",
        outcome="success",
        user=user,
        device="SYN-DEV-0007",
        src_ip=src_ip,
        label="attack",
    )

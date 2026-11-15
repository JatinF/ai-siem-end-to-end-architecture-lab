"""Validate a security event before it enters the log."""

from __future__ import annotations

from collections.abc import Mapping

REQUIRED = (
    "event_id",
    "tenant_id",
    "timestamp",
    "epoch",
    "category",
    "action",
    "outcome",
    "user",
    "device",
    "src_ip",
    "asset_id",
    "label",
)


class SchemaError(Exception):
    pass


def validate(payload: Mapping[str, object]) -> None:
    for field in REQUIRED:
        if field not in payload or payload[field] in ("", None):
            raise SchemaError(field)
    tenant = payload["tenant_id"]
    if not isinstance(tenant, str) or not tenant.startswith("SYN-TENANT-"):
        raise SchemaError("tenant_id")
    if not isinstance(payload["epoch"], int):
        raise SchemaError("epoch")
    if payload["label"] not in {"attack", "benign"}:
        raise SchemaError("label")

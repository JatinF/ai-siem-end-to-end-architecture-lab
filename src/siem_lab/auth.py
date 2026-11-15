"""Lab tokens. Comparison is constant-time after a length check."""

from __future__ import annotations

import hmac
from dataclasses import dataclass

TOKENS = {
    "lab-analyst": ("SYN-TENANT-LANTERN", "analyst"),
    "lab-admin": ("SYN-TENANT-LANTERN", "admin"),
    "lab-other": ("SYN-TENANT-OTHER", "analyst"),
}


class AuthError(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(str(status))
        self.status = status


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    role: str


def principal_for(authorization: str | None) -> Principal:
    if authorization is None or not authorization.startswith("Bearer "):
        raise AuthError(401)
    token = authorization.removeprefix("Bearer ")
    for known, (tenant_id, role) in TOKENS.items():
        if len(token) == len(known) and hmac.compare_digest(token, known):
            return Principal(tenant_id=tenant_id, role=role)
    raise AuthError(401)

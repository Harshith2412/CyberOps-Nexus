"""Authentication and server-side RBAC.

Simulation profile: static bearer tokens for fictional lab users (clearly non-secret, simulation only).
Any other profile FAILS CLOSED unless an OIDC (Keycloak) validator is configured — this build does not
include a live Keycloak, so live profiles reject every request with 503 (verification class BLOCKED).
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass

PERMISSIONS: dict[str, set[str]] = {
    "read": {"analyst", "investigator", "operator", "approver", "admin", "auditor"},
    "events:ingest": {"admin", "ingest"},
    "alerts:triage": {"analyst", "investigator", "admin"},
    "alerts:suppress": {"admin"},
    "detections:modify": {"admin"},
    "detections:test": {"investigator", "admin"},
    "incidents:write": {"analyst", "investigator", "operator", "approver", "admin"},
    "investigations:read": {"investigator", "admin", "auditor"},
    "evidence:collect": {"investigator", "admin"},
    "evidence:read": {"investigator", "admin", "auditor"},
    "response:request": {"investigator", "operator", "admin"},
    "response:approve": {"approver", "admin"},
    "response:execute": {"operator", "admin"},
    "workflows:run": {"analyst", "investigator", "operator", "admin"},
    "intel:write": {"investigator", "admin"},
    "vulns:write": {"admin"},
    "assets:write": {"admin"},
    "audit:read": {"auditor", "admin"},
    "risk:write": {"admin"},
    "hunts:run": {"analyst", "investigator", "admin"},
}

SIM_TOKENS = {  # fictional lab identities; tokens are not secrets and only work in the simulation profile
    "sim-analyst": ("ana.riley", {"analyst"}),
    "sim-investigator": ("inv.alex", {"investigator"}),
    "sim-investigator2": ("inv.morgan", {"investigator"}),
    "sim-operator": ("op.jordan", {"operator"}),
    "sim-approver": ("appr.sam", {"approver"}),
    "sim-admin": ("admin.kim", {"admin"}),
    "sim-auditor": ("auditor.lee", {"auditor"}),
    "sim-ingest": ("collector.svc", {"ingest"}),
}


class AuthError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


@dataclass
class Principal:
    user: str
    roles: set[str]

    def can(self, perm: str) -> bool:
        return bool(self.roles & PERMISSIONS[perm])


def authenticate(authorization: str | None, profile: str) -> Principal:
    if profile != "simulation":
        if not os.environ.get("NEXUS_OIDC_ISSUER"):
            raise AuthError(503, "auth_unavailable", "live profile requires OIDC configuration; failing closed")
        raise AuthError(503, "auth_unavailable", "OIDC token validation is not implemented in this build; failing closed")
    if not authorization or not authorization.startswith("Bearer "):
        raise AuthError(401, "unauthenticated", "missing bearer token")
    tok = authorization[7:].strip()
    if tok not in SIM_TOKENS:
        raise AuthError(401, "unauthenticated", "invalid token")
    user, roles = SIM_TOKENS[tok]
    return Principal(user, set(roles))


def require(p: Principal, perm: str) -> None:
    if not p.can(perm):
        raise AuthError(403, "forbidden", f"permission '{perm}' required")


class RateLimiter:
    def __init__(self, per_minute: int = 600):
        self.per_minute = per_minute
        self.hits: dict[str, list[float]] = {}

    def check(self, key: str) -> None:
        now = time.monotonic()
        h = [t for t in self.hits.get(key, []) if now - t < 60]
        if len(h) >= self.per_minute:
            self.hits[key] = h
            raise AuthError(429, "rate_limited", "rate limit exceeded")
        h.append(now)
        self.hits[key] = h

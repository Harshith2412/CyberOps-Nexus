"""Nexus Common Security Event schema (NCSE) v1.0.

Inspired by OCSF/ECS field naming but NOT claimed to be compliant with either.
Fields are optional unless required by the event category (see REQUIRED_BY_CATEGORY).
"""
from __future__ import annotations

import ipaddress
from typing import Any

SCHEMA_VERSION = "1.0"

FIELDS: dict[str, type | tuple] = {
    "event_id": str, "schema_version": str, "event_time": str, "ingestion_time": str,
    "event_source": str, "event_category": str, "event_type": str, "action": str,
    "outcome": str, "severity": str, "confidence": (int, float),
    "asset_id": str, "hostname": str, "operating_system": str, "environment": str,
    "department": str, "asset_criticality": str,
    "user_id": str, "username": str, "identity_type": str, "authentication_method": str,
    "session_id": str,
    "source_ip": str, "destination_ip": str, "source_port": int, "destination_port": int,
    "network_protocol": str, "network_zone": str, "destination_zone": str, "destination_domain": str,
    "bytes_out": int,
    "process_name": str, "process_id": int, "parent_process": str, "file_path": str, "file_hash": str,
    "cloud_provider": str, "cloud_account": str, "cloud_region": str, "resource_id": str,
    "cloud_action": str,
    "container_id": str, "container_image": str, "image_digest": str,
    "kubernetes_namespace": str, "workload_id": str,
    "application_id": str, "http_method": str, "http_status": int, "api_route": str,
    "request_id": str, "tenant_id": str,
    "correlation_id": str, "raw_event_reference": str, "evidence_hash": str,
    "verification_class": str, "rule_id": str, "change_id": str, "attributes": dict,
}

CATEGORIES = {
    "authentication", "iam", "process", "file", "network", "dns", "cloud", "kubernetes",
    "container", "application", "data", "configuration", "telemetry", "detection",
    "vulnerability", "honeypot",
}

REQUIRED_BASE = ["event_id", "schema_version", "event_time", "event_source", "event_category", "event_type"]

REQUIRED_BY_CATEGORY: dict[str, list[str]] = {
    "authentication": ["user_id", "outcome"],
    "iam": ["action"],
    "process": ["hostname", "process_name"],
    "file": ["hostname", "file_path"],
    "network": ["source_ip", "destination_ip"],
    "dns": ["source_ip", "destination_domain"],
    "cloud": ["cloud_account", "cloud_action"],
    "kubernetes": ["kubernetes_namespace", "action"],
    "container": ["workload_id"],
    "application": ["application_id"],
    "data": ["user_id", "action"],
    "configuration": ["action"],
    "telemetry": ["asset_id"],
    "detection": ["rule_id"],
    "vulnerability": ["asset_id"],
    "honeypot": ["source_ip"],
}

OUTCOMES = {"success", "failure", "denied", "unknown"}
SEVERITIES = {"info", "low", "medium", "high", "critical"}
VERIFICATION_CLASSES = {"LIVE_LOCAL", "LIVE_CLOUD", "SIMULATED", "CONTRACT_TESTED", "NOT_RUN", "BLOCKED", "FAILED"}


def _valid_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def validate(ev: dict[str, Any]) -> list[str]:
    """Return a list of validation errors (empty means valid)."""
    errors: list[str] = []
    for f in REQUIRED_BASE:
        if ev.get(f) in (None, ""):
            errors.append(f"missing required field: {f}")
    cat = ev.get("event_category")
    if cat and cat not in CATEGORIES:
        errors.append(f"unknown event_category: {cat}")
    for f in REQUIRED_BY_CATEGORY.get(cat, []):
        if ev.get(f) in (None, ""):
            errors.append(f"missing field required for {cat}: {f}")
    for k, v in ev.items():
        if k.startswith("_") or v is None:
            continue
        if k not in FIELDS:
            errors.append(f"unknown field: {k}")
            continue
        expected = FIELDS[k]
        if isinstance(v, bool) or not isinstance(v, expected):
            errors.append(f"field {k} has wrong type {type(v).__name__}")
    for ipf in ("source_ip", "destination_ip"):
        v = ev.get(ipf)
        if isinstance(v, str) and not _valid_ip(v):
            errors.append(f"invalid IP in {ipf}: {v}")
    for pf in ("source_port", "destination_port"):
        v = ev.get(pf)
        if isinstance(v, int) and not isinstance(v, bool) and not (0 <= v <= 65535):
            errors.append(f"port out of range in {pf}: {v}")
    if ev.get("outcome") and ev["outcome"] not in OUTCOMES:
        errors.append(f"invalid outcome: {ev['outcome']}")
    if ev.get("severity") and ev["severity"] not in SEVERITIES:
        errors.append(f"invalid severity: {ev['severity']}")
    if ev.get("verification_class") and ev["verification_class"] not in VERIFICATION_CLASSES:
        errors.append(f"invalid verification_class: {ev['verification_class']}")
    if ev.get("schema_version") and ev["schema_version"] != SCHEMA_VERSION:
        errors.append(f"unsupported schema_version: {ev['schema_version']}")
    return errors


def public_view(ev: dict) -> dict:
    """Strip internal underscore-prefixed fields."""
    return {k: v for k, v in ev.items() if not k.startswith("_")}

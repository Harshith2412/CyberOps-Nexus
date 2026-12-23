"""Threat intelligence service: indicator store, MISP/STIX import, enrichment and containment gating."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from backend.common.util import iso, parse_time

INDICATOR_TYPES = {"ip", "domain", "url", "sha256", "md5"}
CONTAINMENT_MIN_CONFIDENCE = 80  # indicators below this can enrich but never justify containment alone


@dataclass
class Indicator:
    type: str
    value: str
    confidence: int
    sources: list[str]
    first_seen: float
    last_seen: float
    expires: float | None = None
    tags: list[str] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)
    related: list[str] = field(default_factory=list)
    campaign: str | None = None
    conflicts: list[dict] = field(default_factory=list)
    revoked: bool = False

    @property
    def key(self) -> str:
        return f"{self.type}:{self.value}"

    def active(self, now: float) -> bool:
        return not self.revoked and (self.expires is None or now < self.expires)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["first_seen"] = iso(self.first_seen)
        d["last_seen"] = iso(self.last_seen)
        d["expires"] = iso(self.expires) if self.expires else None
        d["key"] = self.key
        return d


class IndicatorError(ValueError):
    pass


def normalise_value(itype: str, value: str) -> str:
    v = value.strip()
    if itype == "ip":
        try:
            return str(ipaddress.ip_address(v))
        except ValueError as exc:
            raise IndicatorError(f"invalid ip indicator {value!r}") from exc
    if itype == "domain":
        v = v.lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", v):
            raise IndicatorError(f"invalid domain indicator {value!r}")
        return v
    if itype in ("sha256", "md5"):
        n = 64 if itype == "sha256" else 32
        if not re.fullmatch(rf"[0-9a-fA-F]{{{n}}}", v):
            raise IndicatorError(f"invalid {itype} indicator")
        return v.lower()
    if itype == "url":
        if not re.match(r"^https?://", v, re.I):
            raise IndicatorError("invalid url indicator")
        return v
    raise IndicatorError(f"unsupported indicator type {itype}")


class IntelService:
    def __init__(self) -> None:
        self.indicators: dict[str, Indicator] = {}
        self.enrichment_log: list[dict] = []

    def upsert(self, itype: str, value: str, confidence: int, source: str, seen: float,
               expires: float | None = None, tags: list[str] | None = None, attack: list[str] | None = None,
               campaign: str | None = None, related: list[str] | None = None) -> Indicator:
        if itype not in INDICATOR_TYPES:
            raise IndicatorError(f"unsupported indicator type {itype}")
        if not 0 <= int(confidence) <= 100:
            raise IndicatorError("confidence must be 0-100")
        v = normalise_value(itype, value)
        key = f"{itype}:{v}"
        cur = self.indicators.get(key)
        if cur is None:
            cur = Indicator(itype, v, int(confidence), [source], seen, seen, expires, list(tags or []),
                            list(attack or []), list(related or []), campaign)
            self.indicators[key] = cur
            return cur
        # merge (deduplicate) and record conflicting confidence assessments from different sources
        same_source = source in cur.sources
        if not same_source:
            cur.sources.append(source)
        if int(confidence) != cur.confidence:
            # Policy: an update from the same source replaces its assessment; a disagreeing
            # second source is recorded as a conflict and the confidence is averaged (not maxed),
            # so one aggressive feed cannot unilaterally raise an indicator to containment level.
            cur.conflicts.append({"source": source, "confidence": int(confidence)})
            cur.confidence = int(confidence) if same_source else round((cur.confidence + int(confidence)) / 2)
        cur.first_seen = min(cur.first_seen, seen)
        cur.last_seen = max(cur.last_seen, seen)
        if expires is not None:
            cur.expires = max(cur.expires or 0, expires)
        for t in tags or []:
            if t not in cur.tags:
                cur.tags.append(t)
        for a in attack or []:
            if a not in cur.attack:
                cur.attack.append(a)
        if campaign and not cur.campaign:
            cur.campaign = campaign
        return cur

    def revoke(self, key: str) -> bool:
        ind = self.indicators.get(key)
        if not ind:
            return False
        ind.revoked = True
        return True

    def purge_stale(self, now: float) -> int:
        stale = [k for k, i in self.indicators.items() if not i.active(now)]
        for k in stale:
            del self.indicators[k]
        return len(stale)

    def lookup(self, itype: str, value: Any, now: float, min_confidence: int = 0) -> Indicator | None:
        if value is None:
            return None
        try:
            v = normalise_value(itype, str(value))
        except IndicatorError:
            return None
        ind = self.indicators.get(f"{itype}:{v}")
        if ind and ind.active(now) and ind.confidence >= min_confidence:
            return ind
        return None

    def lookup_any(self, value: Any, now: float, min_confidence: int = 0) -> Indicator | None:
        for t in ("ip", "domain", "sha256", "url", "md5"):
            ind = self.lookup(t, value, now, min_confidence)
            if ind:
                return ind
        return None

    def may_authorize_containment(self, ind: Indicator | None, now: float) -> tuple[bool, str]:
        if ind is None:
            return False, "no indicator"
        if not ind.active(now):
            return False, "indicator expired or revoked"
        if ind.confidence < CONTAINMENT_MIN_CONFIDENCE:
            return False, f"indicator confidence {ind.confidence} below {CONTAINMENT_MIN_CONFIDENCE}"
        return True, "indicator active and high-confidence"

    def enrich_values(self, values: dict[str, Any], now: float) -> list[dict]:
        hits = []
        for field_name, val in values.items():
            if val is None:
                continue
            itype = {"source_ip": "ip", "destination_ip": "ip", "destination_domain": "domain",
                     "file_hash": "sha256"}.get(field_name)
            if not itype:
                continue
            ind = self.lookup(itype, val, now)
            if ind:
                hits.append({"field": field_name, "indicator": ind.key, "confidence": ind.confidence,
                             "sources": ind.sources, "fresh_hours": round((now - ind.last_seen) / 3600, 1)})
        return hits

    # ------------------------------------------------------------- importers
    def import_misp_event(self, doc: dict, default_ttl_days: int = 30) -> int:
        """Import a MISP event JSON export ({"Event": {"Attribute": [...]}})."""
        ev = doc.get("Event") or {}
        n = 0
        tmap = {"ip-dst": "ip", "ip-src": "ip", "domain": "domain", "hostname": "domain", "url": "url",
                "sha256": "sha256", "md5": "md5"}
        tlvl = int(ev.get("threat_level_id", 3))
        base_conf = {1: 90, 2: 70, 3: 50, 4: 30}.get(tlvl, 50)
        for a in ev.get("Attribute", []):
            itype = tmap.get(a.get("type"))
            if not itype or not a.get("to_ids", True):
                continue
            seen = parse_time(a.get("timestamp") or ev.get("timestamp"))
            self.upsert(itype, a["value"], base_conf, f"misp:{ev.get('uuid', 'unknown')}", seen,
                        expires=seen + default_ttl_days * 86400, tags=[t.get("name") for t in ev.get("Tag", [])],
                        campaign=ev.get("info"))
            n += 1
        return n

    def import_stix_bundle(self, bundle: dict, default_ttl_days: int = 30) -> int:
        """Import STIX 2.1 indicator objects (OpenCTI export format) with simple equality patterns."""
        n = 0
        pat = re.compile(r"\[(ipv4-addr|domain-name|url|file:hashes\.'SHA-256'):?(?:value)?\s*=\s*'([^']+)'\]")
        tmap = {"ipv4-addr": "ip", "domain-name": "domain", "url": "url", "file:hashes.'SHA-256'": "sha256"}
        for obj in bundle.get("objects", []):
            if obj.get("type") != "indicator":
                continue
            m = pat.search(obj.get("pattern", "").replace("ipv4-addr:value", "ipv4-addr").replace(
                "domain-name:value", "domain-name").replace("url:value", "url"))
            if not m:
                continue
            valid_from = parse_time(obj.get("valid_from") or obj.get("created"))
            expires = parse_time(obj["valid_until"]) if obj.get("valid_until") else valid_from + default_ttl_days * 86400
            self.upsert(tmap[m.group(1)], m.group(2), int(obj.get("confidence", 50)), f"stix:{obj.get('id')}",
                        valid_from, expires=expires, tags=obj.get("labels", []))
            n += 1
        return n

"""Vulnerability findings: Nuclei JSONL and Greenbone/OpenVAS XML import, dedup, exceptions, evidence-based closure.

A finding never implies exploitation; it only raises priority when related suspicious activity exists.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from defusedxml import ElementTree as ET  # hardened parser (no entities/DTD expansion)

from backend.common.util import iso, parse_time, stable_id

SEV_FROM_CVSS = [(9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low")]
NUCLEI_SEV_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.0}


def sev_for(cvss: float) -> str:
    for thr, name in SEV_FROM_CVSS:
        if cvss >= thr:
            return name
    return "info"


@dataclass
class Finding:
    finding_id: str
    asset_id: str
    title: str
    cve: str | None
    cvss: float
    severity: str
    source: str
    first_seen: float
    last_seen: float
    status: str = "open"  # open | remediated | exception
    exception: dict | None = None
    closure_evidence: str | None = None
    history: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["first_seen"], d["last_seen"] = iso(self.first_seen), iso(self.last_seen)
        return d


class VulnError(ValueError):
    pass


class VulnService:
    def __init__(self, resolve_asset: Callable[[str], str | None]):
        self.resolve_asset = resolve_asset
        self.findings: dict[str, Finding] = {}
        self.unmatched: list[dict] = []

    def _add(self, host: str, title: str, cve: str | None, cvss: float, source: str, seen: float) -> Finding | None:
        asset_id = self.resolve_asset(host)
        if not asset_id:
            self.unmatched.append({"host": host, "title": title, "source": source})
            return None
        fid = stable_id("vuln", asset_id, cve or title)
        f = self.findings.get(fid)
        if f:
            f.last_seen = max(f.last_seen, seen)
            if source not in f.source.split(","):
                f.source += "," + source
            if f.status == "remediated":  # regression: seen again after closure
                f.status = "open"
                f.history.append({"at": iso(seen), "event": "reopened", "by": source})
            return f
        f = Finding(fid, asset_id, title, cve, float(cvss), sev_for(float(cvss)), source, seen, seen)
        f.history.append({"at": iso(seen), "event": "created", "by": source})
        self.findings[fid] = f
        return f

    def import_nuclei_jsonl(self, rows: list[dict]) -> int:
        n = 0
        for r in rows:
            info = r.get("info", {})
            sev = str(info.get("severity", "info")).lower()
            cls = info.get("classification") or {}
            cves = cls.get("cve-id") or []
            cvss = float(cls.get("cvss-score") or NUCLEI_SEV_CVSS.get(sev, 0.0))
            host = r.get("ip") or r.get("host", "")
            if self._add(host, info.get("name", r.get("template-id", "unknown")), cves[0].upper() if cves else None,
                         cvss, "nuclei", parse_time(r["timestamp"])):
                n += 1
        return n

    def import_greenbone_xml(self, xml_text: str, scanned_at: str) -> int:
        if "<!DOCTYPE" in xml_text or "<!ENTITY" in xml_text:
            raise VulnError("DTD/entity declarations are rejected (XXE protection)")
        root = ET.fromstring(xml_text)
        n = 0
        seen = parse_time(scanned_at)
        for res in root.iter("result"):
            host = (res.findtext("host") or "").strip()
            nvt = res.find("nvt")
            title = (nvt.findtext("name") if nvt is not None else res.findtext("name")) or "unknown"
            cve = None
            if nvt is not None:
                for ref in nvt.iter("ref"):
                    if ref.get("type") == "cve":
                        cve = ref.get("id")
                        break
            cvss = float(res.findtext("severity") or 0)
            if cvss <= 0:
                continue
            if self._add(host, title, cve, cvss, "greenbone", seen):
                n += 1
        return n

    def grant_exception(self, fid: str, approver: str, until: float, reason: str) -> Finding:
        f = self.findings[fid]
        f.status = "exception"
        f.exception = {"approver": approver, "until": until, "reason": reason}
        f.history.append({"at": iso(until), "event": "exception_granted", "by": approver})
        return f

    def close_with_evidence(self, fid: str, evidence_ref: str | None, actor: str) -> Finding:
        if not evidence_ref:
            raise VulnError("closure requires evidence (e.g. a rescan result reference)")
        f = self.findings[fid]
        f.status = "remediated"
        f.closure_evidence = evidence_ref
        f.history.append({"event": "remediated", "by": actor, "evidence": evidence_ref})
        return f

    def open_for_asset(self, asset_id: str) -> list[Finding]:
        return [f for f in self.findings.values() if f.asset_id == asset_id and f.status != "remediated"]

    def max_cvss(self, asset_id: str | None) -> float:
        if not asset_id:
            return 0.0
        return max((f.cvss for f in self.open_for_asset(asset_id)), default=0.0)

    def expired_exceptions(self, now: float) -> list[Finding]:
        return [f for f in self.findings.values()
                if f.status == "exception" and f.exception and f.exception["until"] <= now]

    def expired_exception_events(self, now: float) -> list[dict[str, Any]]:
        """Produce NCSE events for exceptions that expired while the finding is still unresolved."""
        out = []
        for f in self.expired_exceptions(now):
            out.append({"event_id": stable_id("ev", "vexc", f.finding_id, int(f.exception["until"])),
                        "schema_version": "1.0", "event_time": iso(f.exception["until"]), "_ts": f.exception["until"],
                        "event_source": "nexus_vuln", "event_category": "vulnerability",
                        "event_type": "exception_expired", "action": "exception_expired", "asset_id": f.asset_id,
                        "severity": f.severity, "verification_class": "SIMULATED",
                        "attributes": {"finding_id": f.finding_id, "cve": f.cve or "", "cvss": f.cvss}})
        return out

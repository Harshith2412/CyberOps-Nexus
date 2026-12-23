"""Evidence management: SHA-256 hashing, write-once storage, chain of custody, integrity verification, export.

This is a lab implementation of evidence-handling practice. It is NOT a legally certified forensic process.
"""
from __future__ import annotations

import os
import stat
import time
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from backend.common.util import iso, new_id, sha256_bytes, sha256_file
from backend.storage.db import Database, dumps, loads

READ_ROLES = {"investigator", "admin", "auditor"}
WRITE_ROLES = {"investigator", "operator", "admin", "system"}
MAX_EVIDENCE_BYTES = 50 * 1024 * 1024
EVIDENCE_TYPES = {"log_extract", "process_inventory", "network_connections", "file_metadata", "config_snapshot",
                  "memory_analysis", "disk_analysis", "timeline", "alert_bundle", "response_record", "sandbox_report",
                  "sample_metadata", "hunt_result", "scan_report"}


class EvidenceError(ValueError):
    pass


class EvidenceService:
    def __init__(self, db: Database, store_dir: Path, clock: Callable[[], float] = time.time,
                 emit_event: Callable[[dict], None] | None = None):
        self.db = db
        self.store = Path(store_dir)
        self.store.mkdir(parents=True, exist_ok=True)
        (self.store / "analysis").mkdir(exist_ok=True)
        self.clock = clock
        self.emit_event = emit_event

    def _custody(self, eid: str, actor: str, action: str, detail: Any = None) -> None:
        self.db.execute("INSERT INTO custody(evidence_id, at, actor, action, detail) VALUES (?,?,?,?,?)",
                        (eid, iso(self.clock()), actor, action, dumps(detail or {})))

    def collect(self, *, incident_id: str, asset_id: str | None, evidence_type: str, collection_method: str,
                collector: str, roles: set[str], source_reference: str, content: bytes,
                verification_class: str = "SIMULATED", retention_days: int = 365) -> dict:
        if not roles & WRITE_ROLES:
            raise PermissionError("role cannot collect evidence")
        if evidence_type not in EVIDENCE_TYPES:
            raise EvidenceError(f"unsupported evidence type {evidence_type}")
        if not isinstance(content, (bytes, bytearray)) or len(content) == 0:
            raise EvidenceError("evidence content must be non-empty bytes")
        if len(content) > MAX_EVIDENCE_BYTES:
            raise EvidenceError("evidence exceeds size limit")
        eid = new_id("EVD")
        path = self.store / f"{eid}.bin"  # server-generated name: no user-controlled path components
        with open(path, "xb") as fh:
            fh.write(content)
        os.chmod(path, stat.S_IRUSR | stat.S_IRGRP)  # write-once (read-only) storage
        digest = sha256_bytes(bytes(content))
        now = self.clock()
        rec = {"evidence_id": eid, "incident_id": incident_id, "asset_id": asset_id, "evidence_type": evidence_type,
               "collection_method": collection_method, "collection_timestamp": iso(now), "collector_identity": collector,
               "source_reference": source_reference, "file_size": len(content), "sha256": digest,
               "storage_location": str(path.relative_to(self.store.parent)) if self.store.parent in path.parents else str(path),
               "verification_class": verification_class, "retention_policy": f"{retention_days}d",
               "integrity_verification_status": "verified_at_collection"}
        self.db.execute("INSERT INTO evidence(evidence_id, incident_id, sha256, doc) VALUES (?,?,?,?)",
                        (eid, incident_id, digest, dumps(rec)))
        self._custody(eid, collector, "collected", {"sha256": digest, "method": collection_method})
        return rec

    def _path(self, rec: dict) -> Path:
        return self.store / f"{rec['evidence_id']}.bin"

    def get(self, eid: str, actor: str, roles: set[str]) -> dict:
        if not roles & READ_ROLES:
            raise PermissionError("role cannot access evidence")
        rows = self.db.query("SELECT doc FROM evidence WHERE evidence_id=?", (eid,))
        if not rows:
            raise KeyError(eid)
        self._custody(eid, actor, "accessed")
        rec = loads(rows[0]["doc"])
        rec["chain_of_custody"] = self.custody(eid)
        return rec

    def list(self, incident_id: str | None = None) -> list[dict]:
        rows = self.db.query("SELECT doc FROM evidence WHERE incident_id=? ORDER BY evidence_id", (incident_id,)) \
            if incident_id else self.db.query("SELECT doc FROM evidence ORDER BY evidence_id")
        return [loads(r["doc"]) for r in rows]

    def custody(self, eid: str) -> list[dict]:
        rows = self.db.query("SELECT at, actor, action, detail FROM custody WHERE evidence_id=? ORDER BY id", (eid,))
        for r in rows:
            r["detail"] = loads(r["detail"])
        return rows

    def verify(self, eid: str, actor: str) -> dict:
        rows = self.db.query("SELECT doc FROM evidence WHERE evidence_id=?", (eid,))
        if not rows:
            raise KeyError(eid)
        rec = loads(rows[0]["doc"])
        p = self._path(rec)
        actual = sha256_file(p) if p.exists() else None
        ok = actual == rec["sha256"]
        rec["integrity_verification_status"] = "verified" if ok else "MISMATCH"
        self.db.execute("UPDATE evidence SET doc=? WHERE evidence_id=?", (dumps(rec), eid))
        self._custody(eid, actor, "verified" if ok else "verification_failed", {"expected": rec["sha256"], "actual": actual})
        if not ok and self.emit_event:
            now = self.clock()
            self.emit_event({"event_id": f"ev-evdfail-{eid}-{int(now)}", "schema_version": "1.0", "event_time": iso(now),
                             "_ts": now, "event_source": "nexus_evidence", "event_category": "configuration",
                             "event_type": "evidence_integrity_failed", "action": "verify",
                             "verification_class": rec["verification_class"],
                             "attributes": {"evidence_id": eid, "expected": rec["sha256"], "actual": actual or "missing"}})
        return {"evidence_id": eid, "valid": ok, "expected": rec["sha256"], "actual": actual}

    def analysis_copy(self, eid: str, actor: str, roles: set[str]) -> Path:
        rec = self.get(eid, actor, roles)
        dst = self.store / "analysis" / f"{eid}-{int(self.clock())}.copy"
        dst.write_bytes(self._path(rec).read_bytes())
        os.chmod(dst, stat.S_IRUSR | stat.S_IRGRP)
        self._custody(eid, actor, "analysis_copy_created", {"copy": dst.name})
        return dst

    def transfer(self, eid: str, actor: str, roles: set[str], to_custodian: str, reason: str) -> None:
        if not roles & {"investigator", "admin"}:
            raise PermissionError("role cannot transfer evidence")
        self._custody(eid, actor, "transferred", {"to": to_custodian, "reason": reason})

    def export(self, eids: list[str], dest: Path, actor: str, roles: set[str]) -> dict:
        if not roles & READ_ROLES:
            raise PermissionError("role cannot export evidence")
        manifest = []
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
            for eid in eids:
                rec = self.get(eid, actor, roles)
                v = self.verify(eid, actor)
                if not v["valid"]:
                    raise EvidenceError(f"refusing to export {eid}: integrity mismatch")
                z.write(self._path(rec), arcname=f"{eid}.bin")
                manifest.append(f"{rec['sha256']}  {eid}.bin")
                self._custody(eid, actor, "exported", {"bundle": dest.name})
            z.writestr("evidence_manifest.sha256", "\n".join(manifest) + "\n")
        return {"bundle": str(dest), "sha256": sha256_file(dest), "items": len(eids)}

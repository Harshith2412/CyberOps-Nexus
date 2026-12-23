"""Persistent incident lifecycle with an explicit state machine, optimistic concurrency and closure gates."""
from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from backend.common.util import iso, stable_id
from backend.storage.db import Database, dumps, loads

STATES = ["new_alert", "triage", "investigation", "incident_declared", "containment_requested", "approval",
          "containment_executed", "remediation", "recovery", "independent_verification", "closure",
          "post_incident_review", "escalated"]
TRANSITIONS: dict[str, set[str]] = {
    "new_alert": {"triage"},
    "triage": {"investigation", "closure"},
    "investigation": {"incident_declared", "closure"},
    "incident_declared": {"containment_requested", "remediation", "escalated"},
    "containment_requested": {"approval", "escalated"},
    "approval": {"containment_executed", "containment_requested", "escalated"},
    "containment_executed": {"remediation", "escalated"},
    "remediation": {"recovery", "escalated"},
    "recovery": {"independent_verification", "escalated"},
    "independent_verification": {"closure", "remediation", "escalated"},
    "escalated": {"remediation", "closure"},
    "closure": {"post_incident_review"},
    "post_incident_review": set(),
}
TRANSITION_ROLES: dict[str, set[str]] = {
    "triage": {"analyst", "investigator", "admin"},
    "investigation": {"analyst", "investigator", "admin"},
    "incident_declared": {"investigator", "admin"},
    "containment_requested": {"investigator", "operator", "admin"},
    "approval": {"approver", "admin"},
    "containment_executed": {"operator", "admin", "system"},
    "remediation": {"operator", "investigator", "admin", "system"},
    "recovery": {"operator", "admin", "system"},
    "independent_verification": {"investigator", "admin", "system"},
    "closure": {"investigator", "admin"},
    "post_incident_review": {"investigator", "admin"},
    "escalated": {"investigator", "operator", "admin", "system"},
}


class IncidentError(ValueError):
    pass


class ConcurrencyError(IncidentError):
    pass


class IncidentService:
    def __init__(self, db: Database, clock: Callable[[], float] = time.time,
                 emit_event: Callable[[dict], None] | None = None):
        self.db = db
        self.clock = clock
        self.emit_event = emit_event

    # ------------------------------------------------------------------ persistence
    def _save(self, doc: dict, expected_version: int | None) -> dict:
        now = iso(self.clock())
        doc["updated_at"] = now
        if expected_version is None:
            doc["version"] = 1
            self.db.execute("INSERT INTO incidents(incident_id,title,state,severity,owner,created_at,updated_at,doc,version)"
                            " VALUES (?,?,?,?,?,?,?,?,1)", (doc["incident_id"], doc["title"], doc["state"],
                                                          doc["severity"], doc.get("owner"), doc["created_at"], now,
                                                          dumps(doc)))
            return doc
        doc["version"] = expected_version + 1
        cur = self.db.execute("UPDATE incidents SET title=?, state=?, severity=?, owner=?, updated_at=?, doc=?, version=?"
                              " WHERE incident_id=? AND version=?",
                              (doc["title"], doc["state"], doc["severity"], doc.get("owner"), now, dumps(doc),
                               doc["version"], doc["incident_id"], expected_version))
        if cur.rowcount != 1:
            raise ConcurrencyError(f"incident {doc['incident_id']} was modified concurrently")
        return doc

    def _timeline(self, iid: str, actor: str, kind: str, detail: Any) -> None:
        self.db.execute("INSERT INTO incident_timeline(incident_id, at, actor, kind, detail) VALUES (?,?,?,?,?)",
                        (iid, iso(self.clock()), actor, kind, dumps(detail)))

    def get(self, iid: str) -> dict:
        rows = self.db.query("SELECT doc FROM incidents WHERE incident_id=?", (iid,))
        if not rows:
            raise KeyError(iid)
        return loads(rows[0]["doc"])

    def list(self, state: str | None = None, limit: int = 100, offset: int = 0) -> list[dict]:
        if state:
            rows = self.db.query("SELECT doc FROM incidents WHERE state=? ORDER BY created_at DESC LIMIT ? OFFSET ?",
                                 (state, limit, offset))
        else:
            rows = self.db.query("SELECT doc FROM incidents ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset))
        return [loads(r["doc"]) for r in rows]

    def timeline(self, iid: str) -> list[dict]:
        rows = self.db.query("SELECT at, actor, kind, detail FROM incident_timeline WHERE incident_id=? ORDER BY id", (iid,))
        for r in rows:
            r["detail"] = loads(r["detail"])
        return rows

    # ------------------------------------------------------------------ lifecycle
    def create_from_group(self, group: dict, risk: dict | None, actor: str = "system") -> dict:
        iid = "INC-" + stable_id("x", group["group_id"])[2:12].upper()
        existing = self.db.query("SELECT doc FROM incidents WHERE incident_id=?", (iid,))
        if existing:  # idempotent creation
            return loads(existing[0]["doc"])
        now = self.clock()
        title = f"{group['severity'].title()} correlated activity: {', '.join(group['rules'][:3])}"
        doc = {"incident_id": iid, "title": title, "state": "new_alert", "severity": group["severity"],
               "owner": None, "group_id": group["group_id"], "alert_ids": group["alert_ids"], "rules": group["rules"],
               "assets": group["entities"].get("asset_id", []), "users": group["entities"].get("user_id", []),
               "entities": group["entities"], "risk": risk, "confidence": group["confidence"],
               "indicators": [], "vulnerabilities": [], "notes": [], "tasks": [], "evidence_ids": [],
               "approvals": [], "response_jobs": [], "verification": None, "disposition": None,
               "recommendations": [], "lessons_learned": None, "created_at": iso(now), "_declared_ts": None,
               "_resolved_ts": None, "_created_ts": now, "verification_class": "SIMULATED",
               "first_activity": group["first_time"], "correlation_reasons": group["reasons"]}
        self._save(doc, None)
        self._timeline(iid, actor, "created", {"group_id": group["group_id"], "alerts": len(group["alert_ids"])})
        return doc

    def transition(self, iid: str, to: str, actor: str, roles: set[str], note: str | None = None,
                   disposition: str | None = None) -> dict:
        doc = self.get(iid)
        frm = doc["state"]
        if to not in STATES:
            raise IncidentError(f"unknown state {to}")
        if to not in TRANSITIONS[frm]:
            raise IncidentError(f"illegal transition {frm} -> {to}")
        if not roles & TRANSITION_ROLES[to]:
            raise PermissionError(f"roles {sorted(roles)} cannot move incident to {to}")
        if to == "closure":
            self._check_closure(doc, actor, roles, note, disposition, frm)
            doc["disposition"] = disposition
            doc["_resolved_ts"] = self.clock()
            doc["resolved_at"] = iso(doc["_resolved_ts"])
        if to == "incident_declared":
            doc["_declared_ts"] = self.clock()
            doc["declared_at"] = iso(doc["_declared_ts"])
        doc["state"] = to
        if note:
            doc["notes"].append({"at": iso(self.clock()), "by": actor, "text": note})
        self._save(doc, doc["version"])
        self._timeline(iid, actor, "transition", {"from": frm, "to": to, "note": note})
        return doc

    def _check_closure(self, doc: dict, actor: str, roles: set[str], note: str | None, disposition: str | None,
                       frm: str) -> None:
        reasons = []
        if disposition not in ("true_positive", "false_positive", "benign_true_positive", "escalated_closure"):
            reasons.append("disposition required")
        if not doc["evidence_ids"]:
            reasons.append("at least one evidence record is required")
        if disposition == "true_positive" and not (doc.get("verification") or {}).get("passed"):
            reasons.append("independent verification must pass before closing a true positive")
        if disposition in ("false_positive", "benign_true_positive") and not note:
            reasons.append("a rationale note is required")
        if disposition == "escalated_closure":
            reasons = [r for r in reasons if "evidence" not in r]  # authorized escalation may close without evidence
            if "admin" not in roles or not note:
                reasons.append("escalated closure requires an administrator and a justification")
        if reasons:
            if self.emit_event:
                now = self.clock()
                self.emit_event({"event_id": stable_id("ev", "closure-rej", doc["incident_id"], now),
                                 "schema_version": "1.0", "event_time": iso(now), "_ts": now,
                                 "event_source": "nexus_audit", "event_category": "configuration",
                                 "event_type": "incident_closure_rejected", "action": "close", "user_id": actor,
                                 "verification_class": "SIMULATED",
                                 "attributes": {"incident_id": doc["incident_id"], "reason": "; ".join(reasons)}})
            self._timeline(doc["incident_id"], actor, "closure_rejected", reasons)
            raise IncidentError("closure rejected: " + "; ".join(reasons))

    def update(self, iid: str, actor: str, mutate: Callable[[dict], None], kind: str, detail: Any) -> dict:
        doc = self.get(iid)
        mutate(doc)
        self._save(doc, doc["version"])
        self._timeline(iid, actor, kind, detail)
        return doc

    def add_note(self, iid: str, actor: str, text: str) -> dict:
        return self.update(iid, actor, lambda d: d["notes"].append({"at": iso(self.clock()), "by": actor, "text": text}),
                           "note", {"text": text[:200]})

    def assign(self, iid: str, actor: str, owner: str) -> dict:
        return self.update(iid, actor, lambda d: d.__setitem__("owner", owner), "assigned", {"owner": owner})

    def add_task(self, iid: str, actor: str, title: str, assignee: str) -> dict:
        task = {"task_id": stable_id("tsk", iid, title, assignee), "title": title, "assignee": assignee,
                "status": "open", "created_at": iso(self.clock())}
        return self.update(iid, actor, lambda d: d["tasks"].append(task) if all(
            t["task_id"] != task["task_id"] for t in d["tasks"]) else None, "task", task)

    def attach_evidence(self, iid: str, actor: str, evidence_id: str) -> dict:
        return self.update(iid, actor, lambda d: d["evidence_ids"].append(evidence_id)
                           if evidence_id not in d["evidence_ids"] else None, "evidence", {"evidence_id": evidence_id})

    def record_verification(self, iid: str, actor: str, passed: bool, detail: dict) -> dict:
        v = {"passed": passed, "at": iso(self.clock()), "by": actor, "detail": detail}
        return self.update(iid, actor, lambda d: d.__setitem__("verification", v), "verification", v)

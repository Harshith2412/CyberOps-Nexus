"""Approval-gated, allowlisted response orchestration.

Flow: request -> dry-run preview -> independent approval (requester != approver, unexpired)
      -> execution (idempotent, per-target lock, bounded retries, timeout) -> independent postcondition
      verification -> success | rollback (reversible ops) | escalation (irreversible ops or failed rollback).
Alerts can never trigger execution directly: every high-impact operation needs a human approver.
"""
from __future__ import annotations

import copy
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from backend.common.util import iso, new_id
from backend.storage.db import Database, dumps, loads

ID_RE = re.compile(r"^[A-Za-z0-9._:/@\-]{1,128}$")
PARAM_RE = re.compile(r"^[A-Za-z0-9 ._:/@\-]{1,128}$")  # spaces allowed (group names); no shell metacharacters


class ResponseError(ValueError):
    pass


class TransientAdapterError(Exception):
    pass


class AdapterTimeout(Exception):
    pass


@dataclass(frozen=True)
class Operation:
    name: str
    target_type: str
    reversible: bool
    rollback_policy: str  # "rollback" | "escalate"
    inverse: str | None
    description: str
    compensation: str = ""
    params: tuple = ()


OPERATIONS: dict[str, Operation] = {o.name: o for o in [
    Operation("isolate_endpoint", "host", True, "rollback", "release_endpoint", "Network-isolate a lab endpoint"),
    Operation("release_endpoint", "host", True, "rollback", "isolate_endpoint", "Release endpoint from isolation"),
    Operation("revoke_session", "identity", False, "escalate", None, "Revoke an active session",
              "Irreversible: the user must re-authenticate; no rollback is attempted.", ("session_id",)),
    Operation("suspend_account", "identity", True, "rollback", "enable_account", "Suspend a test account"),
    Operation("enable_account", "identity", True, "rollback", "suspend_account", "Re-enable an account"),
    Operation("remove_group_member", "identity", True, "rollback", None,
              "Remove unauthorized privileged membership", params=("group",)),
    Operation("block_destination", "destination", True, "rollback", "unblock_destination",
              "Block a destination at the lab egress"),
    Operation("unblock_destination", "destination", True, "rollback", "block_destination", "Reverse a temporary block"),
    Operation("deactivate_access_key", "cloud_key", True, "rollback", None, "Deactivate a (simulated) cloud access key"),
    Operation("remediate_public_bucket", "cloud_resource", False, "escalate", None,
              "Remove public access from a (simulated) bucket",
              "Rollback would re-expose data, so failures escalate to a human instead."),
    Operation("isolate_workload", "workload", True, "rollback", None, "Apply deny-all NetworkPolicy to a (simulated) workload"),
]}


class SimulatedEnvironment:
    """Deterministic in-memory model of response targets (SIMULATED verification class)."""

    def __init__(self, inventory: dict):
        self.hosts = {a["hostname"]: {"isolated": False} for a in inventory["assets"]
                      if a["asset_type"] in ("workstation", "server", "domain_controller")}
        self.accounts = {i["user_id"]: {"enabled": i["status"] == "active", "sessions": []}
                         for i in inventory["identities"]}
        self.groups: dict[str, set[str]] = {"Domain Admins": {"adm.kofi", "adm.lena"}, "sudo": {"adm.kofi"},
                                            "Administrators": {"adm.lena"}}
        self.blocked: set[str] = set()
        self.keys = {"AKIAEXAMPLEDORMANT01": "Active", "AKIAEXAMPLEDORMANT02": "Active", "AKIAEXAMPLEACTIVE001": "Active"}
        self.buckets = {a["hostname"]: {"public": a["hostname"] == "s3://nwm-public-site"}
                        for a in inventory["assets"] if a["asset_type"] == "s3_bucket"}
        self.workloads = {a["hostname"]: {"isolated": False} for a in inventory["assets"] if a["asset_type"] == "k8s_workload"}
        # failure injection (used by tests and failure scenarios)
        self.transient_failures: dict[tuple, int] = {}
        self.timeouts: set[tuple] = set()
        self.tamper_after_apply: set[tuple] = set()  # simulates an external process undoing the change
        self.rollback_failures: set[tuple] = set()

    def in_scope(self, op: Operation, target: str) -> bool:
        return target in {"host": self.hosts, "identity": self.accounts, "destination": _AnyDest(),
                          "cloud_key": self.keys, "cloud_resource": self.buckets, "workload": self.workloads}[op.target_type]

    def observe(self, op: Operation, target: str, params: dict) -> dict:
        """Independent read path used for current-state and postcondition checks."""
        if op.target_type == "host":
            return {"isolated": self.hosts[target]["isolated"]}
        if op.target_type == "identity":
            acc = self.accounts[target]
            return {"enabled": acc["enabled"], "sessions": list(acc["sessions"]),
                    "groups": sorted(g for g, m in self.groups.items() if target in m)}
        if op.target_type == "destination":
            return {"blocked": target in self.blocked}
        if op.target_type == "cloud_key":
            return {"status": self.keys[target]}
        if op.target_type == "cloud_resource":
            return {"public": self.buckets[target]["public"]}
        if op.target_type == "workload":
            return {"isolated": self.workloads[target]["isolated"]}
        raise ResponseError("unknown target type")

    def apply(self, op: Operation, target: str, params: dict) -> None:
        k = (op.name, target)
        if self.transient_failures.get(k, 0) > 0:
            self.transient_failures[k] -= 1
            raise TransientAdapterError(f"simulated transient failure for {op.name}")
        if k in self.timeouts:
            raise AdapterTimeout(f"simulated timeout for {op.name}")
        n = op.name
        if n == "isolate_endpoint":
            self.hosts[target]["isolated"] = True
        elif n == "release_endpoint":
            self.hosts[target]["isolated"] = False
        elif n == "revoke_session":
            self.accounts[target]["sessions"] = [s for s in self.accounts[target]["sessions"] if s != params["session_id"]]
        elif n == "suspend_account":
            self.accounts[target]["enabled"] = False
        elif n == "enable_account":
            self.accounts[target]["enabled"] = True
        elif n == "remove_group_member":
            self.groups.setdefault(params["group"], set()).discard(target)
        elif n == "block_destination":
            self.blocked.add(target)
        elif n == "unblock_destination":
            self.blocked.discard(target)
        elif n == "deactivate_access_key":
            self.keys[target] = "Inactive"
        elif n == "remediate_public_bucket":
            self.buckets[target]["public"] = False
        elif n == "isolate_workload":
            self.workloads[target]["isolated"] = True
        if k in self.tamper_after_apply:
            self.restore(op, target, params, None, force=True)

    def restore(self, op: Operation, target: str, params: dict, snapshot: dict | None, force: bool = False) -> None:
        """Rollback to the pre-execution snapshot (or undo, when forced by tamper simulation)."""
        if not force and (op.name, target) in self.rollback_failures:
            raise TransientAdapterError("simulated rollback failure")
        n = op.name
        if n in ("isolate_endpoint", "release_endpoint"):
            self.hosts[target]["isolated"] = (snapshot or {}).get("isolated", n == "release_endpoint")
        elif n in ("suspend_account", "enable_account"):
            self.accounts[target]["enabled"] = (snapshot or {}).get("enabled", n == "suspend_account")
        elif n == "remove_group_member":
            self.groups.setdefault(params["group"], set()).add(target)
        elif n == "block_destination":
            self.blocked.discard(target)
        elif n == "unblock_destination":
            self.blocked.add(target)
        elif n == "deactivate_access_key":
            self.keys[target] = (snapshot or {}).get("status", "Active")
        elif n == "isolate_workload":
            self.workloads[target]["isolated"] = (snapshot or {}).get("isolated", False)
        elif n == "remediate_public_bucket" and force:
            self.buckets[target]["public"] = True
        elif n == "revoke_session" and force:
            self.accounts[target]["sessions"].append(params["session_id"])


class _AnyDest:
    def __contains__(self, item: str) -> bool:
        return bool(re.fullmatch(r"[0-9a-fA-F:.]+|[a-z0-9.-]+\.[a-z]{2,}", item or ""))


def postcondition(op: Operation, state: dict, target: str, params: dict) -> bool:
    n = op.name
    return {
        "isolate_endpoint": lambda: state["isolated"] is True,
        "release_endpoint": lambda: state["isolated"] is False,
        "revoke_session": lambda: params["session_id"] not in state["sessions"],
        "suspend_account": lambda: state["enabled"] is False,
        "enable_account": lambda: state["enabled"] is True,
        "remove_group_member": lambda: params["group"] not in state["groups"],
        "block_destination": lambda: state["blocked"] is True,
        "unblock_destination": lambda: state["blocked"] is False,
        "deactivate_access_key": lambda: state["status"] == "Inactive",
        "remediate_public_bucket": lambda: state["public"] is False,
        "isolate_workload": lambda: state["isolated"] is True,
    }[n]()


class ResponseEngine:
    REQUEST_ROLES = {"investigator", "operator", "admin"}
    APPROVE_ROLES = {"approver", "admin"}
    EXECUTE_ROLES = {"operator", "admin", "system"}

    def __init__(self, db: Database, env: SimulatedEnvironment, ctx: Any, clock: Callable[[], float] = time.time,
                 emit_event: Callable[[dict], None] | None = None, audit: Callable[..., None] | None = None,
                 approval_ttl: int = 1800, request_ttl: int = 86400, max_retries: int = 2):
        self.db, self.env, self.ctx, self.clock = db, env, ctx, clock
        self.emit_event, self.audit = emit_event, audit or (lambda **k: None)
        self.approval_ttl, self.request_ttl, self.max_retries = approval_ttl, request_ttl, max_retries
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    # ------------------------------------------------------------------ persistence helpers
    def _save(self, job: dict) -> None:
        self.db.execute("INSERT INTO response_jobs(job_id, idempotency_key, incident_id, operation, target, state, doc,"
                        " updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(job_id) DO UPDATE SET state=excluded.state,"
                        " doc=excluded.doc, updated_at=excluded.updated_at",
                        (job["job_id"], job["idempotency_key"], job["incident_id"], job["operation"], job["target"],
                         job["state"], dumps(job), iso(self.clock())))

    def get(self, job_id: str) -> dict:
        rows = self.db.query("SELECT doc FROM response_jobs WHERE job_id=?", (job_id,))
        if not rows:
            raise KeyError(job_id)
        return loads(rows[0]["doc"])

    def list(self, state: str | None = None) -> list[dict]:
        rows = self.db.query("SELECT doc FROM response_jobs WHERE state=? ORDER BY updated_at", (state,)) if state else \
            self.db.query("SELECT doc FROM response_jobs ORDER BY updated_at")
        return [loads(r["doc"]) for r in rows]

    def _log(self, job: dict, step: str, detail: Any = None) -> None:
        job["log"].append({"at": iso(self.clock()), "step": step, "detail": detail})

    # ------------------------------------------------------------------ request + dry run
    def request(self, *, operation: str, target: str, incident_id: str, requester: str, roles: set[str],
                idempotency_key: str, justification: dict, params: dict | None = None) -> dict:
        params = dict(params or {})
        if not roles & self.REQUEST_ROLES:
            raise PermissionError("role cannot request response actions")
        op = OPERATIONS.get(operation)
        if op is None:
            raise ResponseError(f"operation {operation!r} is not allowlisted")
        if not isinstance(target, str) or not ID_RE.match(target):
            raise ResponseError("invalid target identifier")
        if set(params) - set(op.params) or any(not isinstance(v, str) or not PARAM_RE.match(v) for v in params.values()):
            raise ResponseError(f"invalid parameters for {operation}; allowed {list(op.params)}")
        if set(op.params) - set(params):
            raise ResponseError(f"missing parameters {sorted(set(op.params) - set(params))}")
        if not ID_RE.match(idempotency_key or ""):
            raise ResponseError("idempotency_key required")
        existing = self.db.query("SELECT doc FROM response_jobs WHERE idempotency_key=?", (idempotency_key,))
        if existing:
            return loads(existing[0]["doc"])
        if not self.env.in_scope(op, target):
            self.audit(actor=requester, action="response.request", resource=target, outcome="rejected_out_of_scope")
            raise ResponseError(f"target {target!r} is outside the authorized environment scope")
        self._check_justification(op, target, justification)
        before = self.env.observe(op, target, params)
        already = postcondition(op, before, target, params)
        now = self.clock()
        job = {"job_id": new_id("JOB"), "idempotency_key": idempotency_key, "incident_id": incident_id,
               "operation": op.name, "target": target, "params": params, "requester": requester,
               "justification": justification, "state": "pending_approval" if not already else "no_op",
               "requested_at": iso(now), "_requested_ts": now, "approval": None, "attempts": 0,
               "dry_run": self._preview(op, target, params, before), "before_state": before, "after_state": None,
               "verification": None, "rollback": None, "escalation": None, "log": [],
               "environment": "simulation", "verification_class": "SIMULATED"}
        self._log(job, "requested", {"by": requester})
        if already:
            self._log(job, "no_op", "target already in desired state")
        self._save(job)
        self.audit(actor=requester, action="response.request", resource=f"{op.name}:{target}", outcome=job["state"])
        return job

    def _check_justification(self, op: Operation, target: str, j: dict) -> None:
        if not isinstance(j, dict) or j.get("type") not in ("indicator", "analyst"):
            raise ResponseError("justification must be {'type': 'indicator'|'analyst', ...}")
        if j["type"] == "indicator":
            ind = self.ctx.ti.lookup_any(j.get("indicator_value"), self.clock())
            ok, why = self.ctx.ti.may_authorize_containment(ind, self.clock())
            if not ok:
                raise ResponseError(f"indicator cannot justify containment: {why}")
        else:
            if not j.get("evidence_ids") or not j.get("rationale"):
                raise ResponseError("analyst justification requires evidence_ids and rationale")

    def _preview(self, op: Operation, target: str, params: dict, before: dict) -> dict:
        asset = self.ctx.asset_for(target)
        ident = self.ctx.identities.get(target)
        impact = "unknown"
        affected = []
        if asset:
            impact = asset["criticality"]
            affected = [asset["department"], f"owner {asset['business_owner']}"]
        elif ident:
            impact = "high" if ident.get("privileged") else "medium"
            affected = [ident["department"]]
        return {"operation": op.name, "description": op.description, "target": target, "params": params,
                "current_state": before, "intended_change": f"{op.name} on {target}", "impact": impact,
                "affected": affected, "reversible": op.reversible, "rollback_policy": op.rollback_policy,
                "compensation": op.compensation or (f"inverse operation {op.inverse}" if op.inverse else "manual restore"),
                "requires_approval": True}

    # ------------------------------------------------------------------ approval
    def approve(self, job_id: str, approver: str, roles: set[str], decision: str = "approve", reason: str = "") -> dict:
        job = self.get(job_id)
        if not roles & self.APPROVE_ROLES:
            raise PermissionError("role cannot approve response actions")
        if approver == job["requester"]:
            self.audit(actor=approver, action="response.approve", resource=job_id, outcome="rejected_self_approval")
            raise PermissionError("requester cannot approve their own response action")
        if job["state"] != "pending_approval":
            raise ResponseError(f"job is {job['state']}, not pending approval")
        now = self.clock()
        if now - job["_requested_ts"] > self.request_ttl:
            job["state"] = "expired"
            self._log(job, "expired", "request too old to approve")
            self._save(job)
            raise ResponseError("request expired")
        if decision == "reject":
            job["state"] = "rejected"
            job["approval"] = {"decision": "rejected", "by": approver, "at": iso(now), "reason": reason}
        else:
            job["state"] = "approved"
            job["approval"] = {"decision": "approved", "by": approver, "at": iso(now), "_ts": now,
                               "expires_at": iso(now + self.approval_ttl), "_expires_ts": now + self.approval_ttl,
                               "reason": reason}
        self._log(job, job["state"], {"by": approver})
        self._save(job)
        self.audit(actor=approver, action="response.approve", resource=job_id, outcome=job["state"])
        return job

    # ------------------------------------------------------------------ execution
    def _unapproved(self, job: dict, actor: str, reason: str) -> None:
        now = self.clock()
        self._log(job, "execution_refused", reason)
        self._save(job)
        self.audit(actor=actor, action="response.execute", resource=job["job_id"], outcome=f"refused: {reason}")
        if self.emit_event:
            self.emit_event({"event_id": f"ev-unappr-{job['job_id']}-{int(now * 1000)}", "schema_version": "1.0",
                             "event_time": iso(now), "_ts": now, "event_source": "nexus_audit",
                             "event_category": "configuration", "event_type": "response_unapproved_attempt",
                             "action": "execute", "user_id": actor, "verification_class": "SIMULATED",
                             "attributes": {"job_id": job["job_id"], "reason": reason}})
        raise PermissionError(f"execution refused: {reason}")

    def execute(self, job_id: str, actor: str, roles: set[str]) -> dict:
        job = self.get(job_id)
        if job["state"] in ("succeeded", "rolled_back", "escalated", "no_op", "failed_verification"):
            return job  # idempotent: terminal jobs are never re-run
        if not roles & self.EXECUTE_ROLES:
            raise PermissionError("role cannot execute response actions")
        appr = job.get("approval") or {}
        if job["state"] != "approved" or appr.get("decision") != "approved":
            self._unapproved(job, actor, "no valid approval")
        if appr.get("by") == job["requester"]:
            self._unapproved(job, actor, "approval not independent")
        if self.clock() > appr["_expires_ts"]:
            job["state"] = "expired"
            self._unapproved(job, actor, "approval expired")
        with self._guard:
            lock = self._locks.setdefault(job["target"], threading.Lock())
        if not lock.acquire(blocking=False):
            raise ResponseError(f"another response job is executing against {job['target']}")
        try:
            running = self.db.query("SELECT job_id FROM response_jobs WHERE target=? AND state='executing' AND job_id<>?",
                                    (job["target"], job_id))
            if running:
                raise ResponseError(f"job {running[0]['job_id']} is executing against {job['target']}")
            return self._run(job, actor)
        finally:
            lock.release()

    def _run(self, job: dict, actor: str) -> dict:
        op = OPERATIONS[job["operation"]]
        t0 = time.perf_counter()
        job["state"] = "executing"
        job["executed_by"] = actor
        job["_exec_start_ts"] = self.clock()
        self._save(job)
        snapshot = self.env.observe(op, job["target"], job["params"])
        error = None
        for attempt in range(1, self.max_retries + 2):
            job["attempts"] = attempt
            try:
                self.env.apply(op, job["target"], job["params"])
                self._log(job, "applied", {"attempt": attempt})
                error = None
                break
            except TransientAdapterError as exc:
                error = str(exc)
                self._log(job, "transient_failure", {"attempt": attempt, "error": error})
            except AdapterTimeout as exc:
                error = f"timeout: {exc}"
                self._log(job, "timeout", {"attempt": attempt})
                break  # timeouts are not retried blindly: state is unknown
        after = self.env.observe(op, job["target"], job["params"])  # independent verification read
        job["after_state"] = after
        ok = error is None and postcondition(op, after, job["target"], job["params"])
        job["verification"] = {"passed": ok, "observed": after, "at": iso(self.clock()),
                               "method": "independent observe() read after apply"}
        if ok:
            job["state"] = "succeeded"
        else:
            self._log(job, "verification_failed", {"error": error, "observed": after})
            self._recover(job, op, snapshot)
        job["duration_ms"] = round((time.perf_counter() - t0) * 1000, 3)
        job["completed_at"] = iso(self.clock())
        self._save(job)
        self.audit(actor=actor, action="response.execute", resource=job["job_id"], outcome=job["state"])
        return job

    def _recover(self, job: dict, op: Operation, snapshot: dict) -> None:
        if op.rollback_policy == "rollback" and op.reversible:
            try:
                self.env.restore(op, job["target"], job["params"], snapshot)
                restored = self.env.observe(op, job["target"], job["params"])
                consistent = all(restored.get(k) == v for k, v in snapshot.items())
                job["rollback"] = {"attempted": True, "restored_state": restored, "consistent": consistent}
                if consistent:
                    job["state"] = "rolled_back"
                    self._log(job, "rolled_back", restored)
                    return
                self._log(job, "rollback_inconsistent", restored)
            except TransientAdapterError as exc:
                job["rollback"] = {"attempted": True, "error": str(exc)}
                self._log(job, "rollback_failed", str(exc))
        job["state"] = "escalated"
        job["escalation"] = {"at": iso(self.clock()), "to": "incident-commander",
                             "reason": "response could not be verified and was not safely rolled back"
                             if op.rollback_policy == "rollback" else op.compensation or "irreversible operation failed"}
        self._log(job, "escalated", job["escalation"])

    def release_inverse(self, job_id: str, requester: str, roles: set[str], idempotency_key: str) -> dict:
        """Request the inverse of a succeeded reversible job (e.g. release from containment)."""
        job = self.get(job_id)
        op = OPERATIONS[job["operation"]]
        if job["state"] != "succeeded" or not op.inverse:
            raise ResponseError("no inverse available for this job")
        return self.request(operation=op.inverse, target=job["target"], incident_id=job["incident_id"],
                            requester=requester, roles=roles, idempotency_key=idempotency_key,
                            justification={"type": "analyst", "evidence_ids": [job["job_id"]],
                                           "rationale": f"recovery: reverse {job['operation']}"},
                            params=copy.deepcopy(job["params"]))

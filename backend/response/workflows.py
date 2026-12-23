"""SOAR workflow catalog (SOAR-01 .. SOAR-22).

Automated workflows (enrichment, incident creation, notification, evidence, validation, recommendations) run
directly. High-impact workflows (SOAR-09..18) only CREATE an approval-gated response request with a dry-run;
execution requires a separate, independent approval via the ResponseEngine.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from backend.common.util import iso, stable_id

RECOMMENDATIONS = {
    "A": ("identity", "Enforce phishing-resistant MFA and smart lockout for affected identities; review sign-in policy."),
    "B": ("endpoint", "Extend application allowlisting / attack-surface-reduction rules on affected hosts."),
    "C": ("network", "Tighten segmentation for the observed zone flows and add egress filtering for the destinations."),
    "D": ("cloud_iam", "Apply least-privilege review to affected principals; rotate or remove long-lived access keys."),
    "E": ("cloud_infra", "Add preventive guardrails (SCP / public-access block / config rules) for the changed resources."),
    "F": ("kubernetes", "Enforce admission policy (approved registries, no privileged/hostPath) in affected namespaces."),
    "G": ("application", "Review API authorization checks and rate limits on the affected routes."),
    "H": ("data", "Review data-access entitlements and DLP coverage for the accessed datasets."),
    "I": ("telemetry", "Close monitoring gaps: alert on agent/forwarder health and require change ids for control changes."),
    "J": ("correlation", "Add the observed multi-stage pattern to tabletop exercises and verify playbook coverage."),
}

HIGH_IMPACT = {
    "SOAR-09": ("Approved test endpoint containment", "isolate_endpoint"),
    "SOAR-10": ("Approved endpoint release from containment", "release_endpoint"),
    "SOAR-11": ("Approved suspicious test session revocation", "revoke_session"),
    "SOAR-12": ("Approved test account suspension", "suspend_account"),
    "SOAR-13": ("Approved removal of unauthorized privileged membership", "remove_group_member"),
    "SOAR-14": ("Approved lab network destination blocking", "block_destination"),
    "SOAR-15": ("Approved reversal of temporary network block", "unblock_destination"),
    "SOAR-16": ("Approved simulated cloud access key deactivation", "deactivate_access_key"),
    "SOAR-17": ("Approved simulated cloud exposure remediation", "remediate_public_bucket"),
    "SOAR-18": ("Approved test Kubernetes workload isolation", "isolate_workload"),
}


class WorkflowError(ValueError):
    pass


def _incident_alerts(p: Any, incident: dict) -> list[dict]:
    return [p.engine.alerts[a] for a in incident["alert_ids"] if a in p.engine.alerts]


def wf_enrich(p, *, alert_id: str, **_) -> dict:
    return p.enrich_alert(p.engine.alerts[alert_id])


def wf_ti_lookup(p, *, value: str, **_) -> dict:
    ind = p.ctx.ti.lookup_any(value, p.clock())
    ok, why = p.ctx.ti.may_authorize_containment(ind, p.clock())
    return {"value": value, "indicator": ind.to_dict() if ind else None, "may_authorize_containment": ok, "reason": why}


def wf_asset(p, *, asset: str, **_) -> dict:
    a = p.ctx.asset_for(asset)
    if not a:
        raise WorkflowError(f"unknown asset {asset}")
    return {k: a[k] for k in ("asset_id", "hostname", "criticality", "exposure", "department", "business_owner",
                              "monitoring_status", "network_zone")}


def wf_vulns(p, *, asset: str, **_) -> dict:
    a = p.ctx.asset_for(asset)
    if not a:
        raise WorkflowError(f"unknown asset {asset}")
    fs = [f.to_dict() for f in p.ctx.vulns.open_for_asset(a["asset_id"])]
    return {"asset_id": a["asset_id"], "open_findings": fs, "max_cvss": p.ctx.vulns.max_cvss(a["asset_id"]),
            "note": "Open findings raise priority only; they do not prove exploitation."}


def wf_create_incidents(p, **_) -> dict:
    if not p.groups:
        p.correlate()
    created = p.create_incidents()
    return {"incidents": [i["incident_id"] for i in created]}


def wf_reassess(p, *, incident_id: str, actor: str = "system", **_) -> dict:
    inc = p.incidents.get(incident_id)
    alerts = _incident_alerts(p, inc)
    risk = p.risk.score(inc["group_id"], alerts, p.clock())
    sev = risk["band"]

    def mut(d):
        d["risk"] = risk
        d["severity"] = sev if ["low", "medium", "high", "critical"].index(sev) > \
            ["low", "medium", "high", "critical"].index(d["severity"]) else d["severity"]
    p.incidents.update(incident_id, actor, mut, "severity_reassessed", {"score": risk["score"], "band": sev})
    return {"incident_id": incident_id, "score": risk["score"], "band": sev}


def wf_assign(p, *, incident_id: str, assignee: str, actor: str = "system", **_) -> dict:
    inc = p.incidents.get(incident_id)
    p.incidents.assign(incident_id, actor, assignee)
    tasks = [f"Validate alerts {', '.join(inc['rules'][:3])}", "Collect and hash evidence (SOAR-19)",
             "Decide containment option per playbook"]
    for t in tasks:
        p.incidents.add_task(incident_id, actor, t, assignee)
    return {"incident_id": incident_id, "assignee": assignee, "tasks": tasks}


def wf_notify(p, *, incident_id: str, recipient: str, **_) -> dict:
    inc = p.incidents.get(incident_id)
    return p.notify(recipient, f"[{inc['severity'].upper()}] {inc['incident_id']}", inc["title"])


def wf_collect_evidence(p, *, incident_id: str, actor: str = "system", roles: set | None = None, **_) -> dict:
    inc = p.incidents.get(incident_id)
    alerts = _incident_alerts(p, inc)
    src = sorted({e for a in alerts for e in a["source_event_ids"]})
    events = [{k: v for k, v in p.events_by_id[e].items() if not k.startswith("_")} for e in src if e in p.events_by_id]
    bundle = {"incident_id": incident_id, "alerts": [{k: v for k, v in a.items() if not k.startswith("_")} for a in alerts],
              "events": events, "collected_at": iso(p.clock())}
    rec = p.evidence.collect(incident_id=incident_id, asset_id=(inc["assets"] or [None])[0], evidence_type="alert_bundle",
                             collection_method="nexus event-store export (SOAR-19)", collector=actor,
                             roles=roles or {"system"}, source_reference=f"events:{len(events)} alerts:{len(alerts)}",
                             content=json.dumps(bundle, sort_keys=True, default=str).encode())
    p.incidents.attach_evidence(incident_id, actor, rec["evidence_id"])
    return rec


def wf_recovery_validation(p, *, incident_id: str, actor: str = "system", **_) -> dict:
    """Independently re-observe target state. A containment that was later reversed by its inverse
    (recovery) is validated through the inverse job's postcondition, i.e. the target is back in service."""
    from backend.response.engine import OPERATIONS, postcondition
    jobs = sorted([j for j in p.response.list() if j["incident_id"] == incident_id and j["state"] != "expired"],
                  key=lambda j: j["requested_at"])
    checks = []
    for i, j in enumerate(jobs):
        op = OPERATIONS[j["operation"]]
        later_inverse = [k for k in jobs[i + 1:] if op.inverse and k["operation"] == op.inverse
                         and k["target"] == j["target"] and k["state"] == "succeeded"]
        if j["state"] != "succeeded":
            checks.append({"job_id": j["job_id"], "operation": j["operation"], "ok": False, "reason": f"job state {j['state']}"})
            continue
        if later_inverse:
            checks.append({"job_id": j["job_id"], "operation": j["operation"], "ok": bool(j["verification"]["passed"]),
                           "reason": f"verified at execution; superseded by recovery job {later_inverse[-1]['job_id']}"})
            continue
        now_state = p.env.observe(op, j["target"], j["params"])
        checks.append({"job_id": j["job_id"], "operation": j["operation"],
                       "ok": postcondition(op, now_state, j["target"], j["params"]), "observed": now_state})
    passed = bool(checks) and all(c["ok"] for c in checks)
    p.incidents.record_verification(incident_id, actor, passed, {"checks": checks, "method": "independent re-observation"})
    return {"incident_id": incident_id, "passed": passed, "checks": checks}


def wf_failed_response(p, *, incident_id: str, actor: str = "system", **_) -> dict:
    jobs = [j for j in p.response.list() if j["incident_id"] == incident_id and j["state"] in ("escalated", "rolled_back")]
    if not jobs:
        return {"incident_id": incident_id, "action": "none", "reason": "no failed jobs"}
    inc = p.incidents.get(incident_id)
    from backend.incidents.service import TRANSITIONS
    if inc["state"] != "escalated" and "escalated" in TRANSITIONS[inc["state"]]:
        p.incidents.transition(incident_id, "escalated", actor, {"system"},
                               note=f"automated response {[j['job_id'] for j in jobs]} failed verification")
    p.notify("incident-commander", f"Response failure on {incident_id}",
             "; ".join(f"{j['operation']} {j['target']} -> {j['state']}" for j in jobs))
    return {"incident_id": incident_id, "action": "escalated", "jobs": [(j["job_id"], j["state"]) for j in jobs]}


def wf_hardening(p, *, incident_id: str, actor: str = "system", **_) -> dict:
    inc = p.incidents.get(incident_id)
    alerts = _incident_alerts(p, inc)
    recs = []
    for cat in sorted({a["category"] for a in alerts}):
        area, text = RECOMMENDATIONS[cat]
        ev = [a["alert_id"] for a in alerts if a["category"] == cat]
        recs.append({"id": stable_id("rec", incident_id, cat), "area": area, "recommendation": text,
                     "evidence_alerts": ev, "rules": sorted({a["rule_id"] for a in alerts if a["category"] == cat}),
                     "status": "proposed", "auto_apply": False})
    for a in inc["assets"]:
        if p.ctx.vulns.max_cvss(a) >= 7.0:
            recs.append({"id": stable_id("rec", incident_id, "vuln", a), "area": "vulnerability",
                         "recommendation": f"Prioritise patching of open high/critical findings on {a}.",
                         "evidence_assets": [a], "status": "proposed", "auto_apply": False})
    for j in p.response.list():
        if j["incident_id"] == incident_id and j["state"] in ("escalated", "rolled_back"):
            recs.append({"id": stable_id("rec", j["job_id"]), "area": "runbook",
                         "recommendation": f"Update runbook for {j['operation']}: verification failed ({j['state']}).",
                         "evidence_jobs": [j["job_id"]], "status": "proposed", "auto_apply": False})
    p.incidents.update(incident_id, actor, lambda d: d.__setitem__("recommendations", recs), "recommendations",
                       {"count": len(recs)})
    return {"incident_id": incident_id, "recommendations": recs}


def _high_impact(op: str) -> Callable:
    def fn(p, *, incident_id: str, target: str, requester: str, roles: set, idempotency_key: str, justification: dict,
           params: dict | None = None, **_) -> dict:
        return p.response.request(operation=op, target=target, incident_id=incident_id, requester=requester, roles=roles,
                                  idempotency_key=idempotency_key, justification=justification, params=params)
    return fn


WORKFLOWS: dict[str, dict] = {
    "SOAR-01": {"name": "Alert enrichment", "kind": "automated", "fn": wf_enrich},
    "SOAR-02": {"name": "Threat-intelligence lookup", "kind": "automated", "fn": wf_ti_lookup},
    "SOAR-03": {"name": "Asset criticality enrichment", "kind": "automated", "fn": wf_asset},
    "SOAR-04": {"name": "Vulnerability correlation", "kind": "automated", "fn": wf_vulns},
    "SOAR-05": {"name": "Automatic incident creation", "kind": "automated", "fn": wf_create_incidents},
    "SOAR-06": {"name": "Incident severity reassessment", "kind": "automated", "fn": wf_reassess},
    "SOAR-07": {"name": "Investigation task assignment", "kind": "automated", "fn": wf_assign},
    "SOAR-08": {"name": "Analyst notification", "kind": "automated", "fn": wf_notify},
    **{k: {"name": v[0], "kind": "approval_required", "operation": v[1], "fn": _high_impact(v[1])}
       for k, v in HIGH_IMPACT.items()},
    "SOAR-19": {"name": "Forensic evidence collection and hashing", "kind": "automated", "fn": wf_collect_evidence},
    "SOAR-20": {"name": "Recovery validation and incident closure preparation", "kind": "automated",
                "fn": wf_recovery_validation},
    "SOAR-21": {"name": "Failed response rollback or escalation", "kind": "automated", "fn": wf_failed_response},
    "SOAR-22": {"name": "Post-incident hardening recommendation", "kind": "automated", "fn": wf_hardening},
}


def run_workflow(p: Any, wid: str, actor: str, roles: set[str], **kwargs) -> dict:
    wf = WORKFLOWS.get(wid)
    if not wf:
        raise WorkflowError(f"unknown workflow {wid}")
    allowed = {"analyst", "investigator", "operator", "admin", "system"}
    if not roles & allowed:
        raise PermissionError("role cannot run workflows")
    if wf["kind"] == "approval_required":
        kwargs.setdefault("requester", actor)
        kwargs.setdefault("roles", roles)
    else:
        kwargs.setdefault("actor", actor)
        kwargs.setdefault("roles", roles)
    try:
        result = wf["fn"](p, **kwargs)
        status = "pending_approval" if wf["kind"] == "approval_required" else "succeeded"
        if isinstance(result, dict) and result.get("state") == "no_op":
            status = "no_op"
    except Exception as exc:
        p.audit(actor=actor, action=f"workflow.{wid}", resource=str(kwargs.get("incident_id", "")), outcome=f"failed: {exc}",
                roles=roles)
        p.workflow_runs.append({"workflow": wid, "at": iso(p.clock()), "actor": actor, "status": "failed",
                                "error": str(exc)})
        raise
    p.audit(actor=actor, action=f"workflow.{wid}", resource=str(kwargs.get("incident_id", "")), outcome=status, roles=roles)
    p.workflow_runs.append({"workflow": wid, "name": wf["name"], "at": iso(p.clock()), "actor": actor, "status": status,
                            "result_ref": (result.get("job_id") or result.get("evidence_id") or result.get("incident_id"))
                            if isinstance(result, dict) else None})
    return result

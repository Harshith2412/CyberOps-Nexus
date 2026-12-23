"""CyberOps Nexus REST API (/api/v1). Every route authenticates, authorizes server-side and is audited."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

import yaml
from fastapi import Body, FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response

from backend.auth.rbac import AuthError, Principal, RateLimiter, authenticate, require
from backend.common.util import ROOT, iso, read_json
from backend.detection.engine import RuleError
from backend.detection.testing import run_rule_case
from backend.evidence.service import EvidenceError
from backend.hunting.engine import run_hunt, to_opensearch
from backend.incidents.service import ConcurrencyError, IncidentError
from backend.integrations.registry import load_manifest
from backend.intelligence.service import IndicatorError
from backend.platform import Platform
from backend.response.engine import ResponseError
from backend.response.workflows import WORKFLOWS, WorkflowError, run_workflow
from backend.risk.engine import PolicyError
from backend.vulnerabilities.service import VulnError

MAX_LIMIT = 500
PUBLIC_ALERT = lambda a: {k: v for k, v in a.items() if not k.startswith("_")}  # noqa: E731


def bootstrap_platform(data_dir: Path, variant: str = "dev", seed: int = 1337) -> Platform:
    from backend.platform import SimClock
    from lab.simulator.generate import START, build_dataset
    ds = build_dataset(seed, variant)
    p = Platform(ds["inventory"], data_dir, clock=SimClock(START))
    p.load_intel(ds["intel"])
    p.load_vulns(ds["vulns"])
    p.run_stream(ds["envelopes"])
    p.correlate()
    run_workflow(p, "SOAR-05", "system", {"system"})
    p.labels = ds["labels"]  # kept for the dashboard's scenario view only; never used by detection
    return p


def create_app(platform: Platform | None = None, profile: str | None = None, rate_per_minute: int = 600) -> FastAPI:
    profile = profile or os.environ.get("NEXUS_PROFILE", "simulation")
    app = FastAPI(title="CyberOps Nexus API", version="1.0.0",
                  description="Unified detection, intelligence, automation and incident response (Simulation profile).")
    state: dict[str, Any] = {"p": platform}
    limiter = RateLimiter(rate_per_minute)

    def P() -> Platform:
        if state["p"] is None:
            state["p"] = bootstrap_platform(Path(tempfile.mkdtemp(prefix="nexus-api-")))
        return state["p"]

    # ------------------------------------------------------------ middleware / errors
    @app.middleware("http")
    async def correlation_mw(request: Request, call_next):
        cid = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex
        if len(cid) > 64 or not all(c.isalnum() or c in "-_" for c in cid):
            cid = uuid.uuid4().hex
        request.state.cid = cid
        t0 = time.perf_counter()
        resp = await call_next(request)
        resp.headers["X-Correlation-ID"] = cid
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        if state["p"] is not None:
            lat = state["p"].metrics.setdefault("api_latency_ms", [])
            lat.append((time.perf_counter() - t0) * 1000)
            del lat[:-5000]
            if resp.status_code >= 400:
                state["p"].metrics["api_errors"] = state["p"].metrics.get("api_errors", 0) + 1
        return resp

    def err(status: int, code: str, msg: str, request: Request) -> JSONResponse:
        return JSONResponse(status_code=status, content={"error": {"code": code, "message": msg,
                                                                    "correlation_id": getattr(request.state, "cid", None)}})

    @app.exception_handler(AuthError)
    async def _auth(request: Request, exc: AuthError):
        if state["p"] is not None and exc.status in (401, 403):
            state["p"].audit(actor="?", action=f"{request.method} {request.url.path}", resource=request.url.path,
                             outcome=f"denied:{exc.code}", correlation_id=request.state.cid)
        return err(exc.status, exc.code, exc.message, request)

    @app.exception_handler(PermissionError)
    async def _perm(request: Request, exc: PermissionError):
        return err(403, "forbidden", str(exc), request)

    for E, code in ((ResponseError, "invalid_response_request"), (IncidentError, "invalid_incident_operation"),
                    (EvidenceError, "invalid_evidence"), (IndicatorError, "invalid_indicator"), (VulnError, "invalid_vuln"),
                    (WorkflowError, "invalid_workflow"), (RuleError, "invalid_rule_operation"), (PolicyError, "invalid_policy")):
        def make(c):
            async def h(request: Request, exc: Exception):
                status = 409 if isinstance(exc, ConcurrencyError) else 400
                return err(status, c, str(exc), request)
            return h
        app.add_exception_handler(E, make(code))

    @app.exception_handler(KeyError)
    async def _nf(request: Request, exc: KeyError):
        return err(404, "not_found", f"not found: {exc}", request)

    def auth(request: Request, perm: str = "read") -> Principal:
        pr = authenticate(request.headers.get("Authorization"), profile)
        limiter.check(pr.user)
        require(pr, perm)
        return pr

    def audit(pr: Principal, request: Request, action: str, resource: str, outcome: str = "ok", detail: Any = None):
        P().audit(actor=pr.user, action=action, resource=resource, outcome=outcome, roles=pr.roles,
                  correlation_id=request.state.cid, detail=detail)

    def page(items: list, limit: int, offset: int) -> dict:
        limit = max(1, min(limit, MAX_LIMIT))
        offset = max(0, offset)
        return {"total": len(items), "limit": limit, "offset": offset, "items": items[offset:offset + limit]}

    # ------------------------------------------------------------ health (not counted as operations)
    @app.get("/healthz", include_in_schema=False)
    def health():
        return {"status": "ok", "profile": profile}

    @app.get("/readyz", include_in_schema=False)
    def ready():
        return {"ready": state["p"] is not None}

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(ROOT / "frontend" / "index.html")

    # ------------------------------------------------------------ assets / identities
    @app.get("/api/v1/assets")
    def assets(request: Request, q: str = "", asset_type: str = "", limit: int = 100, offset: int = 0):
        auth(request)
        items = [a for a in P().ctx.assets.values() if (not asset_type or a["asset_type"] == asset_type)
                 and (not q or q.lower() in a["hostname"].lower())]
        return page(items, limit, offset)

    @app.get("/api/v1/assets/{asset_id}")
    def asset(asset_id: str, request: Request):
        auth(request)
        a = P().ctx.asset_for(asset_id)
        if not a:
            raise KeyError(asset_id)
        return {**a, "open_findings": [f.to_dict() for f in P().ctx.vulns.open_for_asset(a["asset_id"])]}

    @app.patch("/api/v1/assets/{asset_id}/criticality")
    def set_crit(asset_id: str, request: Request, body: dict = Body(...)):
        pr = auth(request, "assets:write")
        a = P().ctx.asset_for(asset_id)
        if not a:
            raise KeyError(asset_id)
        if body.get("criticality") not in ("low", "medium", "high", "critical"):
            raise IncidentError("criticality must be low|medium|high|critical")
        old = a["criticality"]
        a["criticality"] = body["criticality"]
        audit(pr, request, "asset.criticality", asset_id, detail={"from": old, "to": a["criticality"]})
        return a

    @app.get("/api/v1/identities")
    def identities(request: Request, department: str = "", limit: int = 100, offset: int = 0):
        auth(request)
        items = [i for i in P().ctx.identities.values() if not department or i["department"] == department]
        return page(items, limit, offset)

    @app.get("/api/v1/identities/{user_id}")
    def identity(user_id: str, request: Request):
        auth(request)
        return P().ctx.identities[user_id]

    # ------------------------------------------------------------ events
    @app.get("/api/v1/events")
    def events(request: Request, category: str = "", user_id: str = "", hostname: str = "", source: str = "",
               q: str = "", limit: int = 100, offset: int = 0):
        auth(request)
        out = []
        for e in reversed(P().events):
            if (category and e.get("event_category") != category) or (user_id and e.get("user_id") != user_id) or \
                    (hostname and e.get("hostname") != hostname) or (source and e.get("event_source") != source):
                continue
            if q and q.lower() not in json.dumps(e, default=str).lower():
                continue
            out.append({k: v for k, v in e.items() if not k.startswith("_")})
            if len(out) >= offset + min(limit, MAX_LIMIT):
                break
        return {"limit": limit, "offset": offset, "items": out[offset:]}

    @app.get("/api/v1/events/{event_id}")
    def event(event_id: str, request: Request):
        auth(request)
        e = P().events_by_id[event_id]
        return {k: v for k, v in e.items() if not k.startswith("_")}

    @app.post("/api/v1/events")
    def ingest(request: Request, body: dict = Body(...)):
        pr = auth(request, "events:ingest")
        envs = body.get("envelopes")
        if not isinstance(envs, list) or len(envs) > 5000:
            raise IncidentError("envelopes must be a list of at most 5000 items")
        p = P()
        before = (p.pipeline.stats.accepted, p.pipeline.stats.dead_lettered, p.pipeline.stats.duplicates)
        for e in envs:
            e = dict(e)
            e["verification_class"] = e.get("verification_class") if e.get("verification_class") in (
                "SIMULATED", "CONTRACT_TESTED", "LIVE_LOCAL") else "LIVE_LOCAL"
            ev = p.pipeline.ingest_one(e)
            if ev:
                p._store(ev)
                p._process(ev)
                p.drain_pending()
        s = p.pipeline.stats
        res = {"accepted": s.accepted - before[0], "dead_lettered": s.dead_lettered - before[1],
               "duplicates": s.duplicates - before[2]}
        audit(pr, request, "events.ingest", "events", detail=res)
        return res

    # ------------------------------------------------------------ alerts
    @app.get("/api/v1/alerts")
    def alerts(request: Request, severity: str = "", rule_id: str = "", category: str = "", entity: str = "",
               status: str = "", limit: int = 100, offset: int = 0):
        auth(request)
        items = []
        for a in sorted(P().engine.alerts.values(), key=lambda a: a["_first_ts"], reverse=True):
            if (severity and a["severity"] != severity) or (rule_id and a["rule_id"] != rule_id) or \
                    (category and a["category"] != category) or (status and a["status"] != status):
                continue
            if entity and not any(entity in map(str, v) for v in a["entities"].values()):
                continue
            items.append(PUBLIC_ALERT(a))
        return page(items, limit, offset)

    @app.get("/api/v1/alerts/{alert_id}")
    def alert(alert_id: str, request: Request):
        auth(request)
        a = P().engine.alerts[alert_id]
        g = next((g for g in P().groups.values() if alert_id in g["alert_ids"]), None)
        return {**PUBLIC_ALERT(a), "correlation_group": g["group_id"] if g else None,
                "related_alerts": [x for x in (g["alert_ids"] if g else []) if x != alert_id]}

    @app.get("/api/v1/alerts/{alert_id}/risk")
    def alert_risk(alert_id: str, request: Request):
        auth(request)
        return P().risk.score(alert_id, [P().engine.alerts[alert_id]], P().clock())

    @app.post("/api/v1/alerts/{alert_id}/enrich")
    def alert_enrich(alert_id: str, request: Request):
        pr = auth(request, "alerts:triage")
        return run_workflow(P(), "SOAR-01", pr.user, pr.roles, alert_id=alert_id)

    @app.post("/api/v1/alerts/{alert_id}/assign")
    def alert_assign(alert_id: str, request: Request, body: dict = Body(...)):
        pr = auth(request, "alerts:triage")
        a = P().engine.alerts[alert_id]
        a["assignee"] = str(body.get("assignee", pr.user))[:64]
        audit(pr, request, "alert.assign", alert_id, detail={"assignee": a["assignee"]})
        return PUBLIC_ALERT(a)

    @app.post("/api/v1/alerts/{alert_id}/status")
    def alert_status(alert_id: str, request: Request, body: dict = Body(...)):
        pr = auth(request, "alerts:triage")
        st = body.get("status")
        if st not in ("new", "acknowledged", "investigating", "resolved_benign", "resolved_malicious"):
            raise IncidentError("invalid alert status")
        a = P().engine.alerts[alert_id]
        a["status"] = st
        audit(pr, request, "alert.status", alert_id, detail={"status": st})
        return PUBLIC_ALERT(a)

    # ------------------------------------------------------------ detections
    @app.get("/api/v1/detections")
    def detections(request: Request, category: str = "", status: str = "", limit: int = 200, offset: int = 0):
        auth(request)
        counts: dict[str, int] = {}
        for a in P().engine.alerts.values():
            counts[a["rule_id"]] = counts.get(a["rule_id"], 0) + 1
        items = [{"id": r.id, "name": r.name, "category": r.category, "kind": r.kind, "severity": r.severity,
                  "confidence": r.confidence, "status": r.status, "version": r.version, "attack": r.meta.get("attack", []),
                  "playbook": r.meta.get("playbook"), "alerts": counts.get(r.id, 0)}
                 for r in P().engine.rules.values() if (not category or r.category == category)
                 and (not status or r.status == status)]
        return page(items, limit, offset)

    @app.get("/api/v1/detections/{rule_id}")
    def detection(rule_id: str, request: Request):
        auth(request)
        r = P().engine.rules[rule_id]
        return {"id": r.id, "name": r.name, "kind": r.kind, "category": r.category, "severity": r.severity,
                "confidence": r.confidence, "status": r.status, "version": r.version, "where": r.where, "steps": r.steps,
                "group_by": r.group_by, "threshold": r.threshold, "window": r.window, "meta": r.meta}

    @app.post("/api/v1/detections/{rule_id}/status")
    def detection_status(rule_id: str, request: Request, body: dict = Body(...)):
        pr = auth(request, "detections:modify")
        r = P().engine.rules[rule_id]
        old = r.status
        P().engine.set_status(rule_id, str(body.get("status")))
        if body.get("status") == "deprecated":
            P().pending.append({"event_id": f"ev-ruledis-{rule_id}-{uuid.uuid4().hex[:8]}", "schema_version": "1.0",
                                "event_time": iso(P().clock()), "_ts": P().clock(), "event_source": "nexus_audit",
                                "event_category": "configuration", "event_type": "rule_disabled", "action": "disable",
                                "user_id": pr.user, "verification_class": "LIVE_LOCAL",
                                "attributes": {"rule": rule_id, "approved": bool(body.get("approval_ref"))}})
            P().drain_pending()
        audit(pr, request, "detection.status", rule_id, detail={"from": old, "to": r.status})
        return {"id": rule_id, "status": r.status}

    @app.post("/api/v1/detections/{rule_id}/test")
    def detection_test(rule_id: str, request: Request):
        auth(request, "detections:test")
        from backend.context import Context
        from backend.detection.testing import load_fixture_intel
        from lab.simulator.inventory import build_inventory
        ctx = Context(build_inventory())
        load_fixture_intel(ctx)
        r = P().engine.rules[rule_id]
        return {"rule_id": rule_id, "results": [run_rule_case(r, ctx, c) for c in ("positive", "negative")]}

    @app.get("/api/v1/detections/suppressions/list")
    def suppressions(request: Request):
        auth(request)
        return {"items": P().engine.suppressions}

    @app.post("/api/v1/detections/suppressions")
    def add_suppression(request: Request, body: dict = Body(...)):
        pr = auth(request, "alerts:suppress")
        if body.get("rule_id") not in P().engine.rules or not body.get("reason"):
            raise IncidentError("rule_id (existing) and reason required")
        hours = min(float(body.get("hours", 24)), 24 * 30)
        s = P().engine.add_suppression(body["rule_id"], str(body["field"]), body["value"], P().clock() + hours * 3600,
                                       pr.user, str(body["reason"]))
        audit(pr, request, "detection.suppress", body["rule_id"], detail=s)
        return s

    # ------------------------------------------------------------ correlations / risk
    @app.get("/api/v1/correlations")
    def correlations(request: Request, candidates_only: bool = False, limit: int = 100, offset: int = 0):
        auth(request)
        items = [{k: v for k, v in g.items() if not k.startswith("_") and k != "source_event_ids"}
                 | {"risk": P().group_risk.get(g["group_id"], {}).get("score")}
                 for g in P().groups.values() if not candidates_only or g["incident_candidate"]]
        return page(sorted(items, key=lambda g: -(g["risk"] or 0)), limit, offset)

    @app.get("/api/v1/correlations/{group_id}")
    def correlation(group_id: str, request: Request):
        auth(request)
        g = P().groups[group_id]
        return {**{k: v for k, v in g.items() if not k.startswith("_")}, "risk": P().group_risk.get(group_id)}

    @app.post("/api/v1/correlations/run")
    def correlate(request: Request):
        pr = auth(request, "alerts:triage")
        groups = P().correlate()
        audit(pr, request, "correlation.run", "correlations")
        return {"groups": len(groups), "incident_candidates": sum(g["incident_candidate"] for g in groups)}

    @app.get("/api/v1/risk/policy")
    def risk_policy(request: Request):
        auth(request)
        return {"active": P().risk.policy, "history": P().risk.policy_history}

    @app.put("/api/v1/risk/policy")
    def put_risk_policy(request: Request, body: dict = Body(...)):
        pr = auth(request, "risk:write")
        pol = P().risk.update_policy(body, pr.user, pr.roles)
        audit(pr, request, "risk.policy", f"v{pol['version']}")
        return pol

    # ------------------------------------------------------------ incidents
    @app.get("/api/v1/incidents")
    def incidents(request: Request, state_: str = Query("", alias="state"), limit: int = 100, offset: int = 0):
        auth(request)
        items = P().incidents.list(state=state_ or None, limit=10000)
        return page([{k: v for k, v in i.items() if not k.startswith("_")} for i in items], limit, offset)

    @app.get("/api/v1/incidents/{incident_id}")
    def incident(incident_id: str, request: Request):
        auth(request)
        i = P().incidents.get(incident_id)
        return {k: v for k, v in i.items() if not k.startswith("_")}

    @app.post("/api/v1/incidents")
    def create_incident(request: Request, body: dict = Body(...)):
        pr = auth(request, "incidents:write")
        g = P().groups[body["group_id"]]
        inc = P().incidents.create_from_group(g, P().group_risk.get(g["group_id"]), actor=pr.user)
        audit(pr, request, "incident.create", inc["incident_id"])
        return {k: v for k, v in inc.items() if not k.startswith("_")}

    @app.post("/api/v1/incidents/{incident_id}/transition")
    def transition(incident_id: str, request: Request, body: dict = Body(...)):
        pr = auth(request, "incidents:write")
        try:
            inc = P().incidents.transition(incident_id, str(body.get("to")), pr.user, pr.roles, note=body.get("note"),
                                           disposition=body.get("disposition"))
        finally:
            P().drain_pending()
        audit(pr, request, "incident.transition", incident_id, detail={"to": body.get("to")})
        return {k: v for k, v in inc.items() if not k.startswith("_")}

    @app.post("/api/v1/incidents/{incident_id}/notes")
    def note(incident_id: str, request: Request, body: dict = Body(...)):
        pr = auth(request, "incidents:write")
        text = str(body.get("text", ""))[:4000]
        if not text:
            raise IncidentError("text required")
        return {k: v for k, v in P().incidents.add_note(incident_id, pr.user, text).items() if not k.startswith("_")}

    @app.post("/api/v1/incidents/{incident_id}/tasks")
    def task(incident_id: str, request: Request, body: dict = Body(...)):
        pr = auth(request, "incidents:write")
        inc = P().incidents.add_task(incident_id, pr.user, str(body.get("title", "task"))[:200],
                                     str(body.get("assignee", pr.user))[:64])
        return {"tasks": inc["tasks"]}

    @app.post("/api/v1/incidents/{incident_id}/assign")
    def assign(incident_id: str, request: Request, body: dict = Body(...)):
        pr = auth(request, "incidents:write")
        inc = P().incidents.assign(incident_id, pr.user, str(body.get("owner", pr.user))[:64])
        return {"incident_id": incident_id, "owner": inc["owner"]}

    @app.get("/api/v1/incidents/{incident_id}/timeline")
    def inc_timeline(incident_id: str, request: Request):
        auth(request)
        return {"items": P().incidents.timeline(incident_id)}

    # ------------------------------------------------------------ indicators
    @app.get("/api/v1/indicators")
    def indicators(request: Request, q: str = "", limit: int = 100, offset: int = 0):
        auth(request)
        now = P().clock()
        items = [i.to_dict() | {"active": i.active(now)} for i in P().ctx.ti.indicators.values() if q in i.value]
        return page(items, limit, offset)

    @app.get("/api/v1/indicators/lookup")
    def lookup(request: Request, value: str):
        auth(request)
        return run_workflow(P(), "SOAR-02", "api", {"system"}, value=value)

    @app.post("/api/v1/indicators")
    def add_indicator(request: Request, body: dict = Body(...)):
        pr = auth(request, "intel:write")
        now = P().clock()
        ind = P().ctx.ti.upsert(str(body.get("type")), str(body.get("value")), int(body.get("confidence", 50)),
                                f"analyst:{pr.user}", now, expires=now + float(body.get("ttl_days", 30)) * 86400,
                                tags=[str(t)[:40] for t in body.get("tags", [])][:10])
        audit(pr, request, "indicator.upsert", ind.key)
        return ind.to_dict()

    @app.post("/api/v1/indicators/{key}/revoke")
    def revoke(key: str, request: Request):
        pr = auth(request, "intel:write")
        if not P().ctx.ti.revoke(key):
            raise KeyError(key)
        audit(pr, request, "indicator.revoke", key)
        return {"key": key, "revoked": True}

    # ------------------------------------------------------------ hunts
    @app.get("/api/v1/hunts")
    def hunts(request: Request):
        auth(request)
        return {"items": [{k: h[k] for k in ("id", "name", "category", "hypothesis", "version")} for h in P().hunts]}

    @app.get("/api/v1/hunts/{hunt_id}")
    def hunt(hunt_id: str, request: Request):
        auth(request)
        h = next((h for h in P().hunts if h["id"] == hunt_id), None)
        if not h:
            raise KeyError(hunt_id)
        return {**h, "opensearch": to_opensearch(h, P().ctx)}

    @app.post("/api/v1/hunts/{hunt_id}/run")
    def hunt_run(hunt_id: str, request: Request):
        pr = auth(request, "hunts:run")
        h = next((h for h in P().hunts if h["id"] == hunt_id), None)
        if not h:
            raise KeyError(hunt_id)
        res = run_hunt(h, P().events, P().ctx)
        audit(pr, request, "hunt.run", hunt_id, detail={"rows": res["result_rows"]})
        return res

    # ------------------------------------------------------------ investigations
    @app.get("/api/v1/investigations")
    def investigations(request: Request):
        auth(request, "investigations:read")
        return {"items": [{"id": f.stem, "title": read_json(f)["title"], "scenario": read_json(f)["scenario"]}
                          for f in sorted((ROOT / "investigations").glob("DFIR-*.json"))]}

    @app.get("/api/v1/investigations/{inv_id}")
    def investigation(inv_id: str, request: Request):
        auth(request, "investigations:read")
        if not inv_id.startswith("DFIR-") or not inv_id[5:].isdigit():
            raise KeyError(inv_id)
        f = ROOT / "investigations" / f"{inv_id}.json"
        if not f.exists():
            raise KeyError(inv_id)
        return read_json(f)

    # ------------------------------------------------------------ evidence
    @app.get("/api/v1/evidence")
    def evidence_list(request: Request, incident_id: str = ""):
        auth(request, "evidence:read")
        return {"items": P().evidence.list(incident_id or None)}

    @app.get("/api/v1/evidence/{evidence_id}")
    def evidence_get(evidence_id: str, request: Request):
        pr = auth(request, "evidence:read")
        return P().evidence.get(evidence_id, pr.user, pr.roles)

    @app.post("/api/v1/evidence")
    def evidence_collect(request: Request, body: dict = Body(...)):
        pr = auth(request, "evidence:collect")
        try:
            content = base64.b64decode(str(body.get("content_b64", "")), validate=True)
        except Exception as exc:  # noqa: BLE001
            raise EvidenceError("content_b64 must be valid base64") from exc
        P().incidents.get(body["incident_id"])
        rec = P().evidence.collect(incident_id=body["incident_id"], asset_id=body.get("asset_id"),
                                   evidence_type=str(body.get("evidence_type")), collection_method="api upload",
                                   collector=pr.user, roles=pr.roles,
                                   source_reference=str(body.get("source_reference", ""))[:200],
                                   content=content, verification_class="LIVE_LOCAL")
        P().incidents.attach_evidence(body["incident_id"], pr.user, rec["evidence_id"])
        audit(pr, request, "evidence.collect", rec["evidence_id"])
        return rec

    @app.post("/api/v1/evidence/{evidence_id}/verify")
    def evidence_verify(evidence_id: str, request: Request):
        pr = auth(request, "evidence:read")
        r = P().evidence.verify(evidence_id, pr.user)
        P().drain_pending()
        return r

    @app.get("/api/v1/evidence/{evidence_id}/custody")
    def evidence_custody(evidence_id: str, request: Request):
        auth(request, "evidence:read")
        return {"items": P().evidence.custody(evidence_id)}

    @app.post("/api/v1/evidence/export")
    def evidence_export(request: Request, body: dict = Body(...)):
        pr = auth(request, "evidence:read")
        ids = [str(x) for x in body.get("evidence_ids", [])][:100]
        dest = Path(tempfile.mkdtemp(prefix="nexus-export-")) / "evidence_bundle.zip"
        res = P().evidence.export(ids, dest, pr.user, pr.roles)
        audit(pr, request, "evidence.export", ",".join(ids), detail={"sha256": res["sha256"]})
        return Response(dest.read_bytes(), media_type="application/zip",
                        headers={"X-Bundle-SHA256": res["sha256"],
                                 "Content-Disposition": "attachment; filename=evidence_bundle.zip"})

    # ------------------------------------------------------------ playbooks / workflows / approvals
    @app.get("/api/v1/playbooks")
    def playbooks(request: Request):
        auth(request)
        return {"items": [{"id": f.stem, "title": yaml.safe_load(f.read_text())["title"]}
                          for f in sorted((ROOT / "playbooks").glob("IR-*.yaml"))]}

    @app.get("/api/v1/playbooks/{pb_id}")
    def playbook(pb_id: str, request: Request):
        auth(request)
        if not pb_id.startswith("IR-") or not pb_id[3:].isdigit():
            raise KeyError(pb_id)
        f = ROOT / "playbooks" / f"{pb_id}.yaml"
        if not f.exists():
            raise KeyError(pb_id)
        return yaml.safe_load(f.read_text())

    @app.get("/api/v1/workflows")
    def workflows(request: Request):
        auth(request)
        return {"items": [{"id": k, "name": v["name"], "kind": v["kind"], "operation": v.get("operation")}
                          for k, v in WORKFLOWS.items()]}

    @app.get("/api/v1/workflows/runs")
    def workflow_runs(request: Request, limit: int = 100, offset: int = 0):
        auth(request)
        return page(list(reversed(P().workflow_runs)), limit, offset)

    @app.post("/api/v1/workflows/{wid}/run")
    def workflow_run(wid: str, request: Request, body: dict = Body(default={})):
        pr = auth(request, "workflows:run")
        if WORKFLOWS.get(wid, {}).get("kind") == "approval_required":
            raise WorkflowError("approval-required workflows are created via POST /api/v1/approvals")
        allowed = {"alert_id", "value", "asset", "incident_id", "assignee", "recipient"}
        kwargs = {k: str(v) for k, v in body.items() if k in allowed}
        res = run_workflow(P(), wid, pr.user, pr.roles, **kwargs)
        return json.loads(json.dumps(res, default=str))

    @app.get("/api/v1/approvals")
    def approvals(request: Request, state_: str = Query("", alias="state")):
        auth(request)
        return {"items": P().response.list(state_ or None)}

    @app.post("/api/v1/approvals")
    def request_response(request: Request, body: dict = Body(...)):
        pr = auth(request, "response:request")
        P().incidents.get(body["incident_id"])
        job = P().response.request(operation=str(body.get("operation")), target=str(body.get("target")),
                                   incident_id=body["incident_id"], requester=pr.user, roles=pr.roles,
                                   idempotency_key=str(body.get("idempotency_key", "")),
                                   justification=body.get("justification") or {}, params=body.get("params"))
        return job

    @app.get("/api/v1/approvals/{job_id}")
    def approval(job_id: str, request: Request):
        auth(request)
        return P().response.get(job_id)

    @app.post("/api/v1/approvals/{job_id}/approve")
    def approve(job_id: str, request: Request, body: dict = Body(default={})):
        pr = auth(request, "response:approve")
        return P().response.approve(job_id, pr.user, pr.roles, "approve", str(body.get("reason", ""))[:500])

    @app.post("/api/v1/approvals/{job_id}/reject")
    def reject(job_id: str, request: Request, body: dict = Body(default={})):
        pr = auth(request, "response:approve")
        return P().response.approve(job_id, pr.user, pr.roles, "reject", str(body.get("reason", ""))[:500])

    @app.post("/api/v1/approvals/{job_id}/execute")
    def execute(job_id: str, request: Request):
        pr = auth(request, "response:execute")
        try:
            return P().response.execute(job_id, pr.user, pr.roles)
        finally:
            P().drain_pending()

    # ------------------------------------------------------------ vulnerabilities
    @app.get("/api/v1/vulnerabilities")
    def vulns(request: Request, asset_id: str = "", status: str = ""):
        auth(request)
        return {"items": [f.to_dict() for f in P().ctx.vulns.findings.values()
                          if (not asset_id or f.asset_id == asset_id) and (not status or f.status == status)]}

    @app.post("/api/v1/vulnerabilities/import")
    def vuln_import(request: Request, body: dict = Body(...)):
        pr = auth(request, "vulns:write")
        fmt = body.get("format")
        if fmt == "nuclei_jsonl":
            n = P().ctx.vulns.import_nuclei_jsonl(list(body.get("rows", []))[:10000])
        elif fmt == "greenbone_xml":
            n = P().ctx.vulns.import_greenbone_xml(str(body.get("xml", "")), str(body.get("scanned_at")))
        else:
            raise VulnError("format must be nuclei_jsonl or greenbone_xml")
        audit(pr, request, "vulns.import", fmt, detail={"imported": n})
        return {"imported": n, "unmatched": len(P().ctx.vulns.unmatched)}

    @app.post("/api/v1/vulnerabilities/{finding_id}/exception")
    def vuln_exc(finding_id: str, request: Request, body: dict = Body(...)):
        pr = auth(request, "vulns:write")
        days = min(float(body.get("days", 30)), 180)
        return P().ctx.vulns.grant_exception(finding_id, pr.user, P().clock() + days * 86400,
                                             str(body.get("reason", ""))[:500]).to_dict()

    @app.post("/api/v1/vulnerabilities/{finding_id}/close")
    def vuln_close(finding_id: str, request: Request, body: dict = Body(...)):
        pr = auth(request, "vulns:write")
        return P().ctx.vulns.close_with_evidence(finding_id, body.get("evidence_ref"), pr.user).to_dict()

    # ------------------------------------------------------------ integrations / metrics / reports / audit
    @app.get("/api/v1/integrations")
    def integrations(request: Request):
        auth(request)
        return {"items": load_manifest()}

    def _metrics() -> dict:
        p = P()
        s = p.pipeline.stats
        lat = p.metrics.get("api_latency_ms", [])
        incs = p.incidents.list(limit=10000)
        return {"events_ingested": s.accepted, "events_dead_lettered": s.dead_lettered, "events_duplicate": s.duplicates,
                "dlq_by_reason": s.by_reason, "alerts": len(p.engine.alerts), "rules_active":
                sum(1 for r in p.engine.rules.values() if r.status in ("enabled", "monitored", "tuned")),
                "alerts_by_severity": {sv: sum(1 for a in p.engine.alerts.values() if a["severity"] == sv)
                                       for sv in ("low", "medium", "high", "critical")},
                "incidents": len(incs), "incidents_by_state": {st: sum(1 for i in incs if i["state"] == st)
                                                                for st in sorted({i["state"] for i in incs})},
                "correlation_groups": len(p.groups), "response_jobs": len(p.response.list()),
                "workflow_runs": len(p.workflow_runs), "duplicate_alert_merges": p.engine.stats.duplicate_merges,
                "detection_latency_ms_p50": round(sorted(p.engine.latencies)[len(p.engine.latencies) // 2] * 1000, 4)
                if p.engine.latencies else None, "api_requests_sampled": len(lat),
                "api_latency_ms_p50": round(sorted(lat)[len(lat) // 2], 3) if lat else None,
                "api_errors": p.metrics.get("api_errors", 0), "monitored_assets":
                sum(1 for a in p.ctx.assets.values() if a["monitoring_status"] == "monitored"),
                "verification_class": "SIMULATED", "profile": profile}

    @app.get("/api/v1/metrics")
    def metrics(request: Request):
        auth(request)
        return _metrics()

    @app.get("/api/v1/metrics/prometheus", response_class=PlainTextResponse)
    def prom(request: Request):
        auth(request)
        m = _metrics()
        lines = []
        for k in ("events_ingested", "events_dead_lettered", "alerts", "rules_active", "incidents", "response_jobs",
                  "workflow_runs", "api_errors"):
            lines += [f"# TYPE nexus_{k} gauge", f"nexus_{k} {m[k]}"]
        for sv, n in m["alerts_by_severity"].items():
            lines.append(f'nexus_alerts_by_severity{{severity="{sv}"}} {n}')
        return "\n".join(lines) + "\n"

    @app.get("/api/v1/reports/evaluation")
    def report_eval(request: Request):
        auth(request)
        f = ROOT / "evaluation" / "results" / "evaluation_summary.json"
        if not f.exists():
            raise KeyError("evaluation not yet run (make evaluate)")
        return read_json(f)

    @app.get("/api/v1/reports/incidents/{incident_id}")
    def report_incident(incident_id: str, request: Request):
        auth(request)
        from backend.reporting.reports import incident_report_markdown
        return PlainTextResponse(incident_report_markdown(P(), incident_id))

    @app.get("/api/v1/audit")
    def audit_log(request: Request, actor: str = "", limit: int = 100, offset: int = 0):
        auth(request, "audit:read")
        # only fixed SQL fragments are concatenated; all values are bound parameters
        sql = ("SELECT at, actor, roles, action, resource, outcome, correlation_id FROM audit_log"  # noqa: S608  # nosec B608 - fixed fragments, bound params
               + (" WHERE actor=?" if actor else "") + " ORDER BY id DESC LIMIT ? OFFSET ?")
        rows = P().db.query(sql,
                            ([actor] if actor else []) + [min(limit, MAX_LIMIT), max(offset, 0)])
        return {"items": rows}

    return app


app = create_app() if os.environ.get("NEXUS_AUTOSTART") == "1" else None

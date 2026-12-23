"""End-to-end evaluation of CyberOps Nexus in the Simulation profile.

Runs the dev and held-out datasets through the same ingestion/detection/correlation code, computes metrics
against separately stored ground truth, exercises response/approval/rollback flows, performs DFIR case
write-ups, runs all hunts, builds ATT&CK coverage and charts, and writes a timestamped evidence run.

Clock semantics:
  * "sim" values use the simulated event clock (event time). Human steps in response exercises advance the
    simulated clock by a fixed, documented MODELED duration (STEP_SECONDS); MTTR is therefore a modeled value.
  * "wall" values are real measurements on this machine (time.perf_counter).
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import platform as pyplatform
import shutil
import stat
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.common.util import iso, parse_time, percentile, read_json, sha256_file, write_json, write_jsonl  # noqa: E402
from backend.forensics.analysis import build_timeline  # noqa: E402
from backend.hunting.engine import run_hunt, to_opensearch  # noqa: E402
from backend.incidents.service import IncidentError  # noqa: E402
from backend.platform import Platform, SimClock  # noqa: E402
from backend.response.engine import ResponseError  # noqa: E402
from backend.response.workflows import run_workflow  # noqa: E402
from lab.simulator.generate import START, build_dataset  # noqa: E402

STEP_SECONDS = 120  # modeled duration of one human step in response exercises (simulated clock)
SEEDS = {"dev": 1337, "heldout": 9001}
INV, APPR, OPER, ANALYST, ADMIN = "inv.alex", "appr.sam", "op.jordan", "ana.riley", "admin.kim"
R_INV, R_APPR, R_OPER, R_AN, R_ADMIN = {"investigator"}, {"approver"}, {"operator"}, {"analyst"}, {"admin"}


# ======================================================================= metrics
def attribution_maps(labels: dict):
    sc_of = {}
    for sid, s in labels["scenarios"].items():
        for e in s["event_ids"]:
            sc_of[e] = sid
    hb_of = {e: sid for sid, s in labels["hard_benign"].items() for e in s["event_ids"]}
    attr = {sid: s["params"]["attribution"] for sid, s in labels["scenarios"].items() if s["params"].get("attribution")}
    return sc_of, hb_of, attr


def alert_scenarios(a: dict, sc_of: dict, attr: dict) -> set:
    out = {sc_of[e] for e in a["source_event_ids"] if e in sc_of}
    for sid, at in attr.items():
        lo, hi = float(at["from"]), float(at["to"])
        if a["rule_id"] == at["rule_id"] and a["group_key"] == at["group_key"] and lo <= a["_first_ts"] <= hi:
            out.add(sid)
    return out


def compute_metrics(p: Platform, labels: dict, stream: dict, corr_wall: float) -> dict:
    sc_of, hb_of, attr = attribution_maps(labels)
    alerts = list(p.engine.alerts.values())
    a_sc = {a["alert_id"]: alert_scenarios(a, sc_of, attr) for a in alerts}
    # ---- alert level
    tp_alerts = [a for a in alerts if a_sc[a["alert_id"]]]
    fp_alerts = [a for a in alerts if not a_sc[a["alert_id"]]]
    # ---- sequence level (unit: labelled sequence = 42 scenarios + 50 hard-benign sequences)
    per_scn = {}
    for sid, s in labels["scenarios"].items():
        hits = [a for a in alerts if sid in a_sc[a["alert_id"]]]
        fired = sorted({a["rule_id"] for a in hits})
        exp = s["expected_rules"]
        first = min((a for a in hits), key=lambda a: parse_time(a["detected_at_watermark"]), default=None)
        per_scn[sid] = {"title": s["title"], "category": s["category"], "evasive": s["evasive"], "expected_rules": exp,
                        "fired_rules": fired, "detected": bool(hits),
                        "expected_detected": [r for r in exp if r in fired], "missed_expected": [r for r in exp if r not in fired],
                        "onset": s["onset"],
                        "first_detection_watermark": first["detected_at_watermark"] if first else None,
                        "mttd_sim_seconds": round(parse_time(first["detected_at_watermark"]) - parse_time(s["onset"]), 1)
                        if first else None}
    hb_flag = {}
    for sid, s in labels["hard_benign"].items():
        ids = set(s["event_ids"])
        fired = sorted({a["rule_id"] for a in alerts if ids & set(a["source_event_ids"])})
        hb_flag[sid] = fired
    TP = sum(1 for v in per_scn.values() if v["detected"])
    FN = len(per_scn) - TP
    FP = sum(1 for v in hb_flag.values() if v)
    TN = len(hb_flag) - FP
    prec = TP / (TP + FP) if TP + FP else 0.0
    rec = TP / (TP + FN) if TP + FN else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    fpr = FP / (FP + TN) if FP + TN else 0.0
    exp_pairs = [(sid, r) for sid, v in per_scn.items() for r in v["expected_rules"]]
    exp_hit = sum(1 for sid, r in exp_pairs if r in per_scn[sid]["fired_rules"])
    # ---- event level benign FPR
    mal = set(sc_of)
    benign_events = [e for e in p.events if e["event_id"] not in mal and e.get("event_category") != "detection"]
    fp_event_ids = {e for a in fp_alerts for e in a["source_event_ids"]}
    benign_fp_events = sum(1 for e in benign_events if e["event_id"] in fp_event_ids)
    # ---- coverage by category
    cov = collections.defaultdict(lambda: [0, 0])
    for v in per_scn.values():
        cov[v["category"]][1] += 1
        cov[v["category"]][0] += int(v["detected"])
    # ---- FP / FN categories
    fp_by_rule = collections.Counter(a["rule_id"] for a in fp_alerts)
    fp_by_source = collections.Counter()
    for a in fp_alerts:
        srcs = {hb_of.get(e, "baseline_benign").rsplit("-", 1)[0] if e in hb_of else "baseline_benign"
                for e in a["source_event_ids"]}
        for s_ in srcs:
            fp_by_source[s_] += 1
    fn = [{"scenario": sid, "category": v["category"], "evasive_variant": v["evasive"], "missed_expected": v["missed_expected"],
           "detected_by_other_rules": v["fired_rules"]} for sid, v in per_scn.items() if v["missed_expected"]]
    # ---- correlation (J rules)
    j_alerts = [a for a in alerts if a["category"] == "J"]
    j_pure = [a for a in j_alerts if len(a_sc[a["alert_id"]]) == 1 and
              all(e in sc_of for e in a["source_event_ids"])]
    j_expected = [(sid, r) for sid, r in exp_pairs if r.startswith("NX-J")]
    j_hit = sum(1 for sid, r in j_expected if r in per_scn[sid]["fired_rules"])
    # ---- incident grouping
    groups = list(p.groups.values())
    g_of = {aid: g["group_id"] for g in groups for aid in g["alert_ids"]}
    grouping = {}
    for sid in per_scn:
        sa = [a for a in alerts if sid in a_sc[a["alert_id"]]]
        if not sa:
            continue
        gids = {g_of[a["alert_id"]] for a in sa}
        complete = len(gids) == 1
        pure = True
        if complete:
            g = p.groups[next(iter(gids))]
            for aid in g["alert_ids"]:
                if a_sc.get(aid, set()) - {sid} or not a_sc.get(aid):
                    pure = False
        grouping[sid] = {"groups": len(gids), "complete": complete, "pure": pure}
    mixed_groups = sum(1 for g in groups if len({s for aid in g["alert_ids"] for s in a_sc[aid]}) > 1)
    grouping_acc = sum(1 for v in grouping.values() if v["complete"] and v["pure"]) / len(grouping) if grouping else 0
    # ---- performance
    lat_ms = [x * 1000 for x in p.engine.latencies]
    mttd = [v["mttd_sim_seconds"] for v in per_scn.values() if v["mttd_sim_seconds"] is not None]
    st = p.engine.stats
    return {
        "dataset": {"variant": labels["variant"], "seed": labels["seed"], "envelopes_delivered": p.pipeline.stats.received,
                    "normalized_events_accepted": p.pipeline.stats.accepted, "benign_events": len(benign_events),
                    "malicious_events": len(mal), "scenarios": len(per_scn), "hard_benign_sequences": len(hb_flag),
                    "delivery_disorder": labels["delivery"], "ingestion": vars(p.pipeline.stats)},
        "sequence_level": {"unit": "labelled sequence (scenario or hard-benign sequence); positive = >=1 alert attributed",
                           "TP": TP, "FN": FN, "FP": FP, "TN": TN, "precision": round(prec, 4), "recall": round(rec, 4),
                           "f1": round(f1, 4), "fpr": round(fpr, 4)},
        "expected_rule_level": {"unit": "(scenario, expected rule) pair", "pairs": len(exp_pairs), "detected": exp_hit,
                                "recall": round(exp_hit / len(exp_pairs), 4)},
        "alert_level": {"unit": "alert", "alerts": len(alerts), "tp_alerts": len(tp_alerts), "fp_alerts": len(fp_alerts),
                        "precision": round(len(tp_alerts) / len(alerts), 4) if alerts else 0.0,
                        "fp_by_rule": dict(fp_by_rule), "fp_by_source": dict(fp_by_source),
                        "severity_distribution": dict(collections.Counter(a["severity"] for a in alerts))},
        "event_level": {"unit": "benign normalized event", "benign_events": len(benign_events),
                        "benign_events_in_fp_alerts": benign_fp_events,
                        "fpr": round(benign_fp_events / len(benign_events), 6) if benign_events else 0.0},
        "coverage_by_category": {k: {"detected": v[0], "total": v[1]} for k, v in sorted(cov.items())},
        "false_negatives": fn,
        "hard_benign_flagged": {k: v for k, v in hb_flag.items() if v},
        "dedup": {"alerts_created": st.alerts_created, "duplicate_merges": st.duplicate_merges,
                  "dedup_rate": round(st.duplicate_merges / (st.alerts_created + st.duplicate_merges), 4)
                  if st.alerts_created + st.duplicate_merges else 0.0,
                  "ingestion_duplicates_dropped": p.pipeline.stats.duplicates, "late_rejected": st.late_rejected},
        "correlation": {"j_alerts": len(j_alerts), "j_alerts_single_scenario": len(j_pure),
                        "precision": round(len(j_pure) / len(j_alerts), 4) if j_alerts else None,
                        "expected_j_detections": len(j_expected), "expected_j_detected": j_hit,
                        "recall": round(j_hit / len(j_expected), 4) if j_expected else None},
        "incident_grouping": {"scenarios_evaluated": len(grouping), "grouping_accuracy": round(grouping_acc, 4),
                              "groups_mixing_scenarios": mixed_groups, "groups": len(groups),
                              "incident_candidates": sum(1 for g in groups if g["incident_candidate"]),
                              "per_scenario": grouping},
        "performance_wall": {"stream_seconds": round(stream["wall_seconds"], 3),
                             "throughput_events_per_sec": round(p.pipeline.stats.accepted / stream["wall_seconds"], 1),
                             "detection_latency_ms_median": round(statistics.median(lat_ms), 4),
                             "detection_latency_ms_p95": round(percentile(lat_ms, 95), 4),
                             "detection_latency_ms_max": round(max(lat_ms), 3),
                             "correlation_seconds": round(corr_wall, 4), "host": pyplatform.platform(),
                             "note": "single-process Python, 1 vCPU sandbox; includes ingestion + detection"},
        "mttd_sim": {"unit": "seconds from scenario onset to first attributed alert (event-time watermark)",
                     "n": len(mttd), "median": statistics.median(mttd) if mttd else None,
                     "p95": round(percentile(mttd, 95), 1) if mttd else None, "max": max(mttd) if mttd else None},
        "per_scenario": per_scn,
    }


# ======================================================================= response exercises
def sync_env(p: Platform) -> None:
    """Derive simulated target state from observed telemetry (group membership changes)."""
    for e in p.events:
        if e.get("event_category") == "iam" and e.get("event_type") == "group_member_added":
            grp = (e.get("attributes") or {}).get("group")
            if grp and e.get("user_id"):
                p.env.groups.setdefault(grp, set()).add(e["user_id"])


def step(p: Platform) -> None:
    p.clock.tick(STEP_SECONDS)


WF_FOR_OP = {"isolate_endpoint": "SOAR-09", "release_endpoint": "SOAR-10", "remove_group_member": "SOAR-13",
             "deactivate_access_key": "SOAR-16", "block_destination": "SOAR-14", "remediate_public_bucket": "SOAR-17",
             "isolate_workload": "SOAR-18", "suspend_account": "SOAR-12", "revoke_session": "SOAR-11"}


def exercise(p: Platform, sid: str, label: dict) -> dict:
    spec = label["response"]
    res = {"scenario": sid, "operation": spec["operation"], "target": spec["target"], "steps": []}
    inc = p.find_incident_for_events(label["event_ids"])
    if not inc:
        res["outcome"] = "no_incident_created"
        return res
    iid = inc["incident_id"]
    res["incident_id"] = iid

    def tr(to, actor, roles, **kw):
        step(p)
        p.incidents.transition(iid, to, actor, roles, **kw)
        res["steps"].append(to)

    tr("triage", ANALYST, R_AN)
    run_workflow(p, "SOAR-07", "system", {"system"}, incident_id=iid, assignee=INV)
    run_workflow(p, "SOAR-08", "system", {"system"}, incident_id=iid, recipient=INV)
    tr("investigation", INV, R_INV)
    ev = run_workflow(p, "SOAR-19", INV, R_INV, incident_id=iid)
    tr("incident_declared", INV, R_INV, note="confirmed by investigator")
    run_workflow(p, "SOAR-06", "system", {"system"}, incident_id=iid)
    tr("containment_requested", INV, R_INV)
    if spec.get("inject") == "tamper":
        p.env.tamper_after_apply.add((spec["operation"], spec["target"]))
    job = run_workflow(p, WF_FOR_OP[spec["operation"]], INV, R_INV, incident_id=iid, target=spec["target"],
                       idempotency_key=f"{iid}-{spec['operation']}", params=spec.get("params"),
                       justification={"type": "analyst", "evidence_ids": [ev["evidence_id"]],
                                      "rationale": f"{sid} confirmed; contain per playbook"})
    res["dry_run"] = job["dry_run"]
    step(p)
    job = p.response.approve(job["job_id"], APPR, R_APPR)
    tr("approval", APPR, R_APPR)
    step(p)
    w0 = time.perf_counter()
    job = p.response.execute(job["job_id"], OPER, R_OPER)
    res["execute_wall_ms"] = round((time.perf_counter() - w0) * 1000, 3)
    res["job"] = {k: job[k] for k in ("job_id", "state", "attempts", "verification", "rollback", "escalation", "duration_ms")}
    if job["state"] != "succeeded":
        out = run_workflow(p, "SOAR-21", "system", {"system"}, incident_id=iid)
        run_workflow(p, "SOAR-22", "system", {"system"}, incident_id=iid)
        res["failure_handling"] = out
        res["outcome"] = f"response {job['state']}; incident escalated"
        res["incident_state"] = p.incidents.get(iid)["state"]
        return res
    tr("containment_executed", OPER, R_OPER)
    tr("remediation", OPER, R_OPER, note="root cause removed in simulation")
    jobs_for_validation = [job]
    if spec.get("release"):
        step(p)
        rel = p.response.release_inverse(job["job_id"], INV, R_INV, f"{iid}-release")
        rel = p.response.approve(rel["job_id"], APPR, R_APPR)
        rel = p.response.execute(rel["job_id"], OPER, R_OPER)
        res["release_job"] = {k: rel[k] for k in ("job_id", "operation", "state", "verification")}
        jobs_for_validation.append(rel)
    tr("recovery", OPER, R_OPER)
    val = run_workflow(p, "SOAR-20", "system", {"system"}, incident_id=iid)
    res["recovery_validation"] = val["passed"]
    tr("independent_verification", INV, R_INV)
    if val["passed"]:
        tr("closure", INV, R_INV, disposition="true_positive", note="contained, recovered and independently verified")
        run_workflow(p, "SOAR-22", "system", {"system"}, incident_id=iid)
        tr("post_incident_review", INV, R_INV)
        res["outcome"] = "resolved"
    else:
        res["outcome"] = "verification_failed"
    res["incident_state"] = p.incidents.get(iid)["state"]
    return res


def safety_checks(p: Platform, labels: dict) -> list[dict]:
    """Negative checks of approval/policy enforcement, executed against the live engine state."""
    checks = []

    def check(name, fn, expect_exc):
        try:
            r = fn()
            ok = expect_exc is None
            checks.append({"check": name, "expected": "allowed" if expect_exc is None else "rejected",
                           "observed": "allowed", "passed": ok, "detail": r if isinstance(r, str) else None})
        except Exception as exc:  # noqa: BLE001 - recording outcome
            ok = expect_exc is not None and isinstance(exc, expect_exc)
            checks.append({"check": name, "expected": "rejected" if expect_exc else "allowed", "observed": "rejected",
                           "passed": ok, "detail": f"{type(exc).__name__}: {exc}"})

    inc = p.find_incident_for_events(labels["scenarios"]["SCN-20"]["event_ids"]) or p.incidents.list(limit=1)[0]
    iid = inc["incident_id"]
    ind = lambda v: {"type": "indicator", "indicator_value": v}  # noqa: E731
    check("low-confidence indicator cannot justify containment",
          lambda: p.response.request(operation="block_destination", target="198.51.100.77", incident_id=iid,
                                     requester=INV, roles=R_INV, idempotency_key="sc-low", justification=ind("198.51.100.77")),
          ResponseError)
    check("expired indicator cannot justify containment",
          lambda: p.response.request(operation="block_destination", target="198.51.100.88", incident_id=iid,
                                     requester=INV, roles=R_INV, idempotency_key="sc-exp", justification=ind("198.51.100.88")),
          ResponseError)
    check("non-allowlisted operation rejected",
          lambda: p.response.request(operation="run_shell", target="WS-ENG-01", incident_id=iid, requester=INV,
                                     roles=R_INV, idempotency_key="sc-shell", justification=ind("198.51.100.66")),
          ResponseError)
    check("out-of-scope target rejected",
          lambda: p.response.request(operation="isolate_endpoint", target="prod-web-real-01", incident_id=iid,
                                     requester=INV, roles=R_INV, idempotency_key="sc-scope",
                                     justification={"type": "analyst", "evidence_ids": ["x"], "rationale": "t"}),
          ResponseError)
    check("parameter injection rejected",
          lambda: p.response.request(operation="remove_group_member", target="alice.ng", incident_id=iid,
                                     requester=INV, roles=R_INV, idempotency_key="sc-inj", params={"group": "x; rm -rf /"},
                                     justification={"type": "analyst", "evidence_ids": ["x"], "rationale": "t"}),
          ResponseError)
    check("analyst role cannot request response", lambda: p.response.request(
        operation="block_destination", target="198.51.100.66", incident_id=iid, requester=ANALYST, roles=R_AN,
        idempotency_key="sc-role", justification=ind("198.51.100.66")), PermissionError)
    job = p.response.request(operation="block_destination", target="198.51.100.66", incident_id=iid, requester=INV,
                             roles=R_INV, idempotency_key="sc-ok", justification=ind("198.51.100.66"))
    checks.append({"check": "high-confidence active indicator accepted for request (dry-run)", "expected": "allowed",
                   "observed": job["state"], "passed": job["state"] == "pending_approval", "detail": job["dry_run"]["impact"]})
    dup = p.response.request(operation="block_destination", target="198.51.100.66", incident_id=iid, requester=INV,
                             roles=R_INV, idempotency_key="sc-ok", justification=ind("198.51.100.66"))
    checks.append({"check": "idempotency key returns existing job", "expected": job["job_id"], "observed": dup["job_id"],
                   "passed": dup["job_id"] == job["job_id"], "detail": None})
    check("execution without approval refused", lambda: p.response.execute(job["job_id"], OPER, R_OPER), PermissionError)
    check("requester cannot self-approve", lambda: p.response.approve(job["job_id"], INV, {"investigator", "approver"}),
          PermissionError)
    p.response.approve(job["job_id"], APPR, R_APPR)
    p.clock.tick(p.response.approval_ttl + 60)
    check("expired approval refused at execution", lambda: p.response.execute(job["job_id"], OPER, R_OPER), PermissionError)
    # closure without evidence on a fresh, unexercised incident
    other = next((i for i in p.incidents.list(limit=1000) if not i["evidence_ids"] and i["state"] == "new_alert"), None)
    if other:
        p.incidents.transition(other["incident_id"], "triage", ANALYST, R_AN)
        check("closure without evidence rejected",
              lambda: p.incidents.transition(other["incident_id"], "closure", INV, R_INV, disposition="false_positive",
                                             note="looks benign"), IncidentError)
    # evidence tamper detection
    if p.evidence.list():
        rec = p.evidence.list()[0]
        path = p.evidence.store / f"{rec['evidence_id']}.bin"
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        with open(path, "ab") as fh:
            fh.write(b"tamper")
        os.chmod(path, stat.S_IRUSR)
        v = p.evidence.verify(rec["evidence_id"], "auditor.lee")
        checks.append({"check": "evidence tampering detected by hash verification", "expected": "mismatch",
                       "observed": "mismatch" if not v["valid"] else "valid", "passed": not v["valid"],
                       "detail": rec["evidence_id"]})
    # audit events generated above must be detected by the platform's own assurance rules
    new = p.drain_pending()
    fired = sorted({a["rule_id"] for a in new})
    for rid in ("NX-I-085", "NX-I-087", "NX-I-088"):
        checks.append({"check": f"platform assurance rule {rid} fired on audit event", "expected": "alert",
                       "observed": "alert" if rid in fired else "none", "passed": rid in fired, "detail": None})
    return checks


# ======================================================================= investigations
DFIR = [("DFIR-01", "Suspicious user authentication", "SCN-06"),
        ("DFIR-02", "Unauthorized privileged group modification", "SCN-05"),
        ("DFIR-03", "Unexpected endpoint process activity", "SCN-10"),
        ("DFIR-04", "Designated file integrity incident", "SCN-11"),
        ("DFIR-05", "Suspicious network connection investigation", "SCN-20"),
        ("DFIR-06", "Synthetic compromised cloud identity incident", "SCN-24"),
        ("DFIR-07", "Unauthorized cloud configuration modification", "SCN-25"),
        ("DFIR-08", "Suspicious container workload observation", "SCN-31"),
        ("DFIR-09", "Suspicious application access activity", "SCN-35"),
        ("DFIR-10", "Correlated multi-source enterprise incident", "SCN-38")]


def investigate(p: Platform, labels: dict, metrics: dict, out_dir: Path) -> list[dict]:
    results = []
    out_dir.mkdir(parents=True, exist_ok=True)
    sc_of, _, attr = attribution_maps(labels)
    for did, title, sid in DFIR:
        lab = labels["scenarios"][sid]
        alerts = [a for a in p.engine.alerts.values() if sid in alert_scenarios(a, sc_of, attr)]
        events = [p.events_by_id[e] for e in lab["event_ids"] if e in p.events_by_id]
        inc = p.find_incident_for_events(lab["event_ids"])
        iid = inc["incident_id"] if inc else f"CASE-{did}"
        if inc and not inc["evidence_ids"]:
            run_workflow(p, "SOAR-19", INV, R_INV, incident_id=iid)
            inc = p.incidents.get(iid)
        if not inc:  # create evidence directly against a case id
            payload = json.dumps({"events": [{k: v for k, v in e.items() if not k.startswith("_")} for e in events]},
                                 sort_keys=True).encode()
            p.evidence.collect(incident_id=iid, asset_id=None, evidence_type="log_extract",
                               collection_method="event-store export", collector=INV, roles=R_INV,
                               source_reference=sid, content=payload)
        evid = p.evidence.list(iid)
        verifs = [p.evidence.verify(e["evidence_id"], INV) for e in evid]
        jobs = [j for j in p.response.list() if inc and j["incident_id"] == iid]
        tl = build_timeline(events, alerts, jobs, evid)
        rules = {r.id: r for r in p.rules}
        alt = sorted({rules[a["rule_id"]].meta.get("false_positives", "") for a in alerts if a["rule_id"] in rules})
        observed = []
        for a in sorted(alerts, key=lambda a: a["_first_ts"]):
            ents = ", ".join(f"{k}={v[0]}" for k, v in a["entities"].items() if k in ("user_id", "hostname", "source_ip",
                                                                                      "resource_id", "workload_id"))
            observed.append(f"{a['first_time']}: rule {a['rule_id']} ({a['rule_name']}) fired on {len(a['source_event_ids'])}"
                            f" source event(s); entities: {ents}")
        rec = {"investigation_id": did, "title": title, "scenario": sid, "incident_id": iid,
               "verification_class": "SIMULATED", "events": len(events), "alerts": [a["alert_id"] for a in alerts],
               "rules_fired": sorted({a["rule_id"] for a in alerts}), "evidence": [
                   {"evidence_id": e["evidence_id"], "sha256": e["sha256"], "type": e["evidence_type"]} for e in evid],
               "integrity_verified": all(v["valid"] for v in verifs) if verifs else False,
               "timeline_entries": len(tl), "response_jobs": [(j["job_id"], j["operation"], j["state"]) for j in jobs],
               "incident_state": inc["state"] if inc else "no incident (below incident threshold)",
               "recovery_verification": (inc or {}).get("verification")}
        results.append(rec)
        md = [f"# {did}: {title}", "", f"**Verification class:** SIMULATED (synthetic telemetry from scenario `{sid}`; "
              "no real systems or users).", "",
              "## Executive summary",
              f"Scenario `{sid}` produced {len(events)} source event(s). {len(alerts)} detection(s) fired "
              f"({', '.join(rec['rules_fired']) or 'none'}). Case state: {rec['incident_state']}.", "",
              "## Incident background", lab["title"] + ".", "",
              "## Investigation hypothesis",
              f"The activity represents {title.lower()} rather than legitimate use.", "",
              "## Evidence inventory"] + [f"- `{e['evidence_id']}` {e['evidence_type']} sha256 `{e['sha256']}`" for e in evid] + [
              "", "## Collection methodology",
              "Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, "
              "hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: "
              f"{'all valid' if rec['integrity_verified'] else 'NOT all valid'}.", "",
              "## Timeline (event time, UTC)"] + [f"- {r['time']} [{r['kind']}] {r['summary']}" for r in tl[:40]] + [
              "", "## Directly observed (from evidence)"] + [f"- {o}" for o in observed] + [
              "", "## Interpretation (analyst assessment, not direct observation)",
              f"- The observations are consistent with {title.lower()}; this is a simulated lab case and the scenario "
              "label (held separately from detection input) confirms it was injected deliberately.",
              "", "## Assessment of scope",
              f"- Entities involved: {sorted({v for a in alerts for k, vs in a['entities'].items() if k in ('user_id', 'hostname', 'resource_id', 'workload_id') for v in vs})[:10]}",
              "", "## Alternative explanations"] + [f"- {x}" for x in alt] + [
              "", "## Response recommendations",
              f"- Follow playbook(s) {sorted({rules[a['rule_id']].meta['playbook'] for a in alerts if a['rule_id'] in rules})}.",
              "", "## Recovery verification",
              f"- {json.dumps(rec['recovery_verification']) if rec['recovery_verification'] else 'No containment was exercised for this case.'}",
              "", "## Known limitations",
              "- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).",
              "- Findings demonstrate the investigation workflow, not real adversary behaviour."]
        (out_dir / f"{did}.md").write_text("\n".join(md) + "\n")
        write_json(out_dir / f"{did}.json", {**rec, "timeline": tl})
    return results


# ======================================================================= ATT&CK
TACTICS = {
    "T1110": "credential-access", "T1078": "initial-access", "T1098": "persistence", "T1136": "persistence",
    "T1556": "credential-access", "T1059": "execution", "T1204": "execution", "T1053": "persistence",
    "T1543": "persistence", "T1547": "persistence", "T1112": "defense-evasion", "T1562": "defense-evasion",
    "T1565": "impact", "T1021": "lateral-movement", "T1046": "discovery", "T1071": "command-and-control",
    "T1133": "initial-access", "T1526": "discovery", "T1535": "defense-evasion", "T1530": "collection",
    "T1578": "defense-evasion", "T1485": "impact", "T1490": "impact", "T1610": "execution", "T1611": "privilege-escalation",
    "T1609": "execution", "T1528": "credential-access", "T1552": "credential-access", "T1213": "collection",
    "T1005": "collection", "T1048": "exfiltration", "T1105": "command-and-control", "T1190": "initial-access",
    "T1070": "defense-evasion",
}


def attack_coverage(p: Platform, labels: dict, rule_tests: dict) -> dict:
    rows = []
    for r in p.rules:
        for t in r.meta.get("attack", []):
            scen = [sid for sid, s in labels["scenarios"].items() if r.id in s["expected_rules"]]
            rows.append({"technique": t, "tactic": TACTICS.get(t.split(".")[0], "unknown"), "rule": r.id,
                         "required_telemetry": r.meta["telemetry"], "validation_scenarios": scen,
                         "test_status": rule_tests.get(r.id, "not_run"), "confidence": r.confidence,
                         "limitations": r.meta["limitations"]})
    techs = sorted({x["technique"] for x in rows})
    layer = {"name": "CyberOps Nexus tested coverage (SIMULATED)", "versions": {"layer": "4.5", "navigator": "4.9.1"},
             "domain": "enterprise-attack", "description": "Techniques with at least one executable, tested Nexus rule. "
             "Coverage = tested defensive observations, not comprehensive detection.",
             "techniques": [{"techniqueID": t, "score": len([x for x in rows if x["technique"] == t]),
                             "comment": ", ".join(x["rule"] for x in rows if x["technique"] == t)} for t in techs],
             "gradient": {"colors": ["#d6e9ff", "#08519c"], "minValue": 0, "maxValue": 4}}
    return {"rows": rows, "techniques": techs, "tactics": dict(collections.Counter(x["tactic"] for x in rows)),
            "unmapped_rules": [r.id for r in p.rules if not r.meta.get("attack")], "layer": layer}


# ======================================================================= charts
def charts(results: dict, out: Path) -> list[str]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    out.mkdir(parents=True, exist_ok=True)
    made = []

    def save(fig, name):
        fig.tight_layout()
        fig.savefig(out / name, dpi=110)
        plt.close(fig)
        made.append(name)

    vs = [v for v in ("dev", "heldout") if v in results]
    fig, ax = plt.subplots(figsize=(7, 4))
    keys = ["precision", "recall", "f1", "fpr"]
    for i, v in enumerate(vs):
        sl = results[v]["metrics"]["sequence_level"]
        ax.bar([k + i * 0.38 for k in range(4)], [sl[k] for k in keys], width=0.38, label=v)
    ax.set_xticks([k + 0.19 for k in range(4)], keys)
    ax.set_ylim(0, 1.05)
    ax.set_title("Sequence-level detection metrics (SIMULATED)")
    ax.legend()
    save(fig, "precision_recall.png")
    for v in vs:
        m = results[v]["metrics"]
        cov = m["coverage_by_category"]
        fig, ax = plt.subplots(figsize=(7, 4))
        ax.bar(list(cov), [c["detected"] / c["total"] for c in cov.values()])
        ax.set_ylim(0, 1.05)
        ax.set_title(f"Scenario detection coverage by category ({v})")
        save(fig, f"coverage_by_category_{v}.png")
        sev = m["alert_level"]["severity_distribution"]
        fig, ax = plt.subplots(figsize=(6, 4))
        order = [s for s in ("low", "medium", "high", "critical") if s in sev]
        ax.bar(order, [sev[s] for s in order])
        ax.set_title(f"Alert severity distribution ({v})")
        save(fig, f"alert_severity_{v}.png")
        fp = m["alert_level"]["fp_by_rule"]
        fig, ax = plt.subplots(figsize=(7, 4))
        ax.barh(list(fp) or ["none"], list(fp.values()) or [0])
        ax.set_title(f"False-positive alerts by rule ({v})")
        save(fig, f"false_positives_{v}.png")
        fn = collections.Counter(x["category"] for x in m["false_negatives"])
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.bar(list(fn) or ["none"], list(fn.values()) or [0])
        ax.set_title(f"Missed expected detections by category ({v})")
        save(fig, f"false_negatives_{v}.png")
    lat = results[vs[0]]["latencies_ms"]
    fig, ax = plt.subplots(figsize=(7, 4))
    cut = percentile(lat, 99.5)
    ax.hist([x for x in lat if x < cut], bins=60)
    ax.set_title("Per-event detection latency, wall-clock ms (dev, <p99.5)")
    save(fig, "detection_latency.png")
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(vs, [results[v]["metrics"]["performance_wall"]["throughput_events_per_sec"] for v in vs])
    ax.set_title("Ingest+detect throughput (events/s, wall-clock)")
    save(fig, "throughput.png")
    rx = [r for v in vs for r in results[v]["responses"] if "execute_wall_ms" in r]
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar([f"{r['scenario']}\n{r['operation'][:14]}" for r in rx], [r["execute_wall_ms"] for r in rx])
    ax.set_title("Approved response execution time (wall ms, incl. verification)")
    save(fig, "response_execution.png")
    states = collections.Counter(i["state"] for i in results[vs[0]]["incidents"])
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.barh(list(states), list(states.values()))
    ax.set_title("Incident lifecycle states at end of run (dev)")
    save(fig, "incident_lifecycle.png")
    wf = collections.Counter(w["status"] for v in vs for w in results[v]["workflow_runs"])
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(list(wf), list(wf.values()))
    ax.set_title("Workflow run outcomes (all runs)")
    save(fig, "workflow_outcomes.png")
    integ = collections.Counter(x["verification_class"] for x in results["integrations"])
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(list(integ), list(integ.values()))
    ax.set_title("Integration verification classes")
    save(fig, "integration_status.png")
    tac = results["attack"]["tactics"]
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.barh(list(tac), list(tac.values()))
    ax.set_title("ATT&CK mappings by tactic (tested rules)")
    save(fig, "attack_coverage.png")
    return made


# ======================================================================= main
def run_variant(variant: str, work: Path, rule_tests: dict) -> dict:
    ds = build_dataset(SEEDS[variant], variant)
    dsdir = ROOT / "evaluation" / "datasets" / variant
    dsdir.mkdir(parents=True, exist_ok=True)
    write_jsonl(dsdir / "envelopes.jsonl", ds["envelopes"])  # detection input (no labels)
    write_json(dsdir / "labels.json", ds["labels"])  # ground truth, stored separately
    write_json(dsdir / "intel_feeds.json", ds["intel"])
    write_json(dsdir / "vuln_reports.json", ds["vulns"])
    clock = SimClock(START)
    if (work / variant).exists():
        shutil.rmtree(work / variant)
    p = Platform(ds["inventory"], work / variant, clock=clock)
    intel = p.load_intel(ds["intel"])
    vulns = p.load_vulns(ds["vulns"])
    stream = p.run_stream(ds["envelopes"])
    c0 = time.perf_counter()
    p.correlate()
    corr_wall = time.perf_counter() - c0
    run_workflow(p, "SOAR-05", "system", {"system"})
    metrics = compute_metrics(p, ds["labels"], stream, corr_wall)
    sync_env(p)
    responses = [exercise(p, sid, lab) for sid, lab in ds["labels"]["scenarios"].items() if lab.get("response")]
    checks = safety_checks(p, ds["labels"])
    incidents = p.incidents.list(limit=10000)
    resolved = [i for i in incidents if i.get("_resolved_ts") and i.get("_declared_ts")]
    declared_unresolved = [i["incident_id"] for i in incidents if i.get("_declared_ts") and not i.get("_resolved_ts")]
    mttr = [i["_resolved_ts"] - i["_declared_ts"] for i in resolved]
    metrics["mttr_sim"] = {"unit": f"seconds, simulated clock; human steps modeled at {STEP_SECONDS}s each",
                           "resolved": len(resolved), "values": mttr,
                           "median": statistics.median(mttr) if mttr else None,
                           "declared_but_unresolved": declared_unresolved,
                           "never_declared": sum(1 for i in incidents if not i.get("_declared_ts")),
                           "note": "Only exercised incidents were declared; the remainder were auto-created and left "
                                   "in new_alert for analysts. Unresolved incidents are disclosed, not excluded silently."}
    jobs = p.response.list()
    exec_jobs = [j for j in jobs if j.get("duration_ms") is not None]
    metrics["response"] = {"jobs": len(jobs), "states": dict(collections.Counter(j["state"] for j in jobs)),
                           "executions": len(exec_jobs),
                           "success_rate": round(sum(j["state"] == "succeeded" for j in exec_jobs) / len(exec_jobs), 4)
                           if exec_jobs else None,
                           "execution_ms_median": statistics.median([j["duration_ms"] for j in exec_jobs]) if exec_jobs else None}
    hunts = {}
    if variant == "dev":
        hdir = ROOT / "hunting" / "opensearch"
        hdir.mkdir(exist_ok=True)
        for h in p.hunts:
            r = run_hunt(h, p.events, p.ctx)
            hunts[h["id"]] = {"name": h["name"], "category": h["category"], "matched_events": r["matched_events"],
                              "result_rows": r["result_rows"], "top": r["rows"][:3]}
            write_json(hdir / f"{h['id']}.json", to_opensearch(h, p.ctx))
    inv = investigate(p, ds["labels"], metrics, ROOT / "investigations") if variant == "dev" else []
    p.save_events(work / variant / "normalized_events.jsonl")
    return {"metrics": metrics, "responses": responses, "safety_checks": checks, "hunts": hunts, "investigations": inv,
            "incidents": [{k: i.get(k) for k in ("incident_id", "state", "severity", "rules", "disposition", "confidence",
                                                 "recommendations")} for i in incidents],
            "workflow_runs": p.workflow_runs, "intel_load": intel, "vuln_load": vulns,
            "latencies_ms": [x * 1000 for x in p.engine.latencies], "platform": p,
            "alerts": [{k: v for k, v in a.items() if not k.startswith("_")} for a in p.engine.alerts.values()],
            "groups": [{k: v for k, v in g.items() if not k.startswith("_")} for g in p.groups.values()],
            "risk_samples": list(p.group_risk.values())[:5]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--variants", default="dev,heldout")
    args = ap.parse_args()
    from pathlib import Path as _P

    from backend.context import Context
    from backend.detection.engine import load_rules
    from backend.detection.testing import load_fixture_intel, run_rule_case
    from backend.integrations.registry import load_manifest
    from lab.simulator.inventory import build_inventory
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run_dir = ROOT / "evidence" / "runs" / stamp
    run_dir.mkdir(parents=True, exist_ok=True)
    cmds = [f"{iso(time.time())} python3 evaluation/run_evaluation.py --variants {args.variants}"]
    # rule validation
    ctx = Context(build_inventory())
    load_fixture_intel(ctx)
    rules = load_rules(_P(ROOT / "detections" / "rules"))
    rt = [run_rule_case(r, ctx, c) for r in rules for c in ("positive", "negative")]
    rule_tests = {r.id: "passed" if all(x["passed"] for x in rt if x["rule_id"] == r.id) else "failed" for r in rules}
    work = ROOT / "evaluation" / "work"
    results: dict = {}
    for v in args.variants.split(","):
        results[v] = run_variant(v, work, rule_tests)
    dev = results.get("dev") or next(iter(results.values()))
    p = dev["platform"]
    att = attack_coverage(p, read_json(ROOT / "evaluation" / "datasets" / "dev" / "labels.json"), rule_tests)
    results["attack"] = att
    results["integrations"] = load_manifest()
    write_json(ROOT / "reports" / "attack_navigator_layer.json", att["layer"])
    made = charts(results, ROOT / "reports" / "charts")
    # benchmark: ingestion-only throughput on held-out envelopes
    from backend.ingestion.pipeline import IngestionPipeline
    env_path = ROOT / "evaluation" / "datasets" / ("heldout" if "heldout" in results else "dev") / "envelopes.jsonl"
    envs = [json.loads(x) for x in open(env_path)]
    pipe = IngestionPipeline(enricher=Context(build_inventory()).enrich)
    b0 = time.perf_counter()
    pipe.ingest(envs)
    bw = time.perf_counter() - b0
    bench = {"ingestion_only_events_per_sec": round(pipe.stats.accepted / bw, 1), "events": pipe.stats.accepted,
             "wall_seconds": round(bw, 3)}
    # ------------------------------------------------ write results + evidence run
    summary = {"run": stamp, "profile": "simulation", "verification_class": "SIMULATED",
               "rules": len(rules), "rule_test_cases": len(rt), "rule_test_cases_passed": sum(x["passed"] for x in rt),
               "variants": {v: {k: results[v]["metrics"][k] for k in ("sequence_level", "expected_rule_level", "alert_level",
                                                                     "event_level", "correlation", "incident_grouping",
                                                                     "dedup", "mttd_sim", "mttr_sim", "response",
                                                                     "performance_wall")}
                            for v in args.variants.split(",")},
               "benchmark": bench, "hunts_executed": len(dev["hunts"]), "investigations": len(dev["investigations"]),
               "safety_checks": {v: {"total": len(results[v]["safety_checks"]),
                                     "passed": sum(c["passed"] for c in results[v]["safety_checks"])}
                                 for v in args.variants.split(",")},
               "attack_techniques": len(att["techniques"]), "charts": made}
    for v in args.variants.split(","):
        r = results[v]
        vd = ROOT / "evaluation" / "results" / v
        write_json(vd / "metrics.json", r["metrics"])
        write_json(vd / "responses.json", r["responses"])
        write_json(vd / "safety_checks.json", r["safety_checks"])
        write_json(vd / "incidents.json", r["incidents"])
        write_json(vd / "alerts.json", r["alerts"])
        write_json(vd / "correlation_groups.json", r["groups"])
        write_json(vd / "workflow_runs.json", r["workflow_runs"])
        write_json(vd / "risk_samples.json", r["risk_samples"])
    write_json(ROOT / "evaluation" / "results" / "hunts.json", dev["hunts"])
    write_json(ROOT / "evaluation" / "results" / "rule_tests.json", rt)
    write_json(ROOT / "evaluation" / "results" / "attack_coverage.json", {k: v for k, v in att.items() if k != "layer"})
    write_json(ROOT / "evaluation" / "results" / "evaluation_summary.json", summary)
    write_json(ROOT / "evaluation" / "benchmarks" / "benchmark.json", bench)
    m = {v: results[v]["metrics"] for v in args.variants.split(",")}
    write_json(run_dir / "run_metadata.json", {"run": stamp, "git": None, "variants": args.variants.split(","),
                                               "seeds": SEEDS, "step_seconds_modeled": STEP_SECONDS})
    write_json(run_dir / "environment.json", {"python": sys.version, "platform": pyplatform.platform(),
                                              "cpu_count": os.cpu_count(), "container_runtime": shutil.which("docker")
                                              or shutil.which("podman"), "go": shutil.which("go"),
                                              "rustc": shutil.which("rustc"), "pwsh": shutil.which("pwsh")})
    write_json(run_dir / "integration_status.json", results["integrations"])
    write_json(run_dir / "detection_results.json", {"rule_tests": rt, **{v: m[v]["alert_level"] for v in m}})
    write_json(run_dir / "correlation_results.json", {v: {"correlation": m[v]["correlation"],
                                                          "incident_grouping": m[v]["incident_grouping"]} for v in m})
    write_json(run_dir / "scenario_results.json", {v: m[v]["per_scenario"] for v in m})
    write_json(run_dir / "false_positive_analysis.json", {v: {"alert_fp_by_rule": m[v]["alert_level"]["fp_by_rule"],
                                                              "fp_by_source": m[v]["alert_level"]["fp_by_source"],
                                                              "hard_benign_flagged": m[v]["hard_benign_flagged"]} for v in m})
    write_json(run_dir / "false_negative_analysis.json", {v: m[v]["false_negatives"] for v in m})
    write_json(run_dir / "incident_results.json", {v: results[v]["incidents"] for v in m})
    write_json(run_dir / "response_workflow_results.json", {v: {"exercises": results[v]["responses"],
                                                                "safety_checks": results[v]["safety_checks"],
                                                                "workflow_runs": results[v]["workflow_runs"],
                                                                "summary": m[v]["response"]} for v in m})
    write_json(run_dir / "forensic_investigation_results.json", dev["investigations"])
    write_json(run_dir / "performance_metrics.json", {**{v: {"wall": m[v]["performance_wall"], "mttd_sim": m[v]["mttd_sim"],
                                                             "mttr_sim": m[v]["mttr_sim"]} for v in m}, "benchmark": bench})
    write_json(run_dir / "evaluation_summary.json", summary)
    for name in ("test_results.xml", "coverage_report.json"):
        src = ROOT / "reports" / name
        if src.exists():
            shutil.copy(src, run_dir / name)
        else:
            (run_dir / f"{name}.NOT_RUN").write_text("pytest has not been run before this evaluation; see `make test`.\n")
    (run_dir / "executed_commands.log").write_text("\n".join(cmds) + "\n")
    lines = [f"{sha256_file(f)}  {f.name}" for f in sorted(run_dir.iterdir()) if f.is_file()]
    (run_dir / "evidence_manifest.sha256").write_text("\n".join(lines) + "\n")
    (ROOT / "evidence" / "runs" / "LATEST").write_text(stamp + "\n")
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

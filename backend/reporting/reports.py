"""Technical and executive incident reports generated from platform state (no free-text invention)."""
from __future__ import annotations

from typing import Any


def incident_report_markdown(p: Any, incident_id: str) -> str:
    inc = p.incidents.get(incident_id)
    alerts = [p.engine.alerts[a] for a in inc["alert_ids"] if a in p.engine.alerts]
    jobs = [j for j in p.response.list() if j["incident_id"] == incident_id]
    ev = p.evidence.list(incident_id)
    tl = p.incidents.timeline(incident_id)
    risk = inc.get("risk") or {}
    L = [f"# Incident report {incident_id}", "",
         f"Verification class: {inc.get('verification_class', 'SIMULATED')} (simulation profile; fictional organisation).", "",
         "## Executive summary",
         f"{inc['title']}. Severity {inc['severity']}, state `{inc['state']}`, disposition `{inc.get('disposition')}`. "
         f"{len(alerts)} alert(s) from {len(inc['rules'])} rule(s); {len(jobs)} response job(s); {len(ev)} evidence record(s).",
         "", "## Risk assessment (advisory)",
         f"Score {risk.get('score')} ({risk.get('band')}), policy v{risk.get('policy_version')}. Missing inputs: "
         f"{risk.get('missing_inputs')}.", ""]
    for c in risk.get("components", []):
        L.append(f"- {c['component']}: value {c['value']} x weight {c['weight']} -> {c['contribution']} ({c['source']})")
    L += ["", "## Detections"]
    for a in sorted(alerts, key=lambda a: a["_first_ts"]):
        L.append(f"- {a['first_time']} `{a['rule_id']}` {a['rule_name']} [{a['severity']}] "
                 f"events={len(a['source_event_ids'])} dupes merged={a['duplicate_count']}")
    L += ["", "## Correlation", *[f"- {r}" for r in inc.get("correlation_reasons", [])], "", "## Response actions"]
    for j in jobs:
        L.append(f"- `{j['job_id']}` {j['operation']} on `{j['target']}` -> **{j['state']}**; requested by {j['requester']}, "
                 f"approved by {(j.get('approval') or {}).get('by')}; "
                 f"verification: {(j.get('verification') or {}).get('passed')}")
        if j.get("rollback"):
            L.append(f"  - rollback: {j['rollback']}")
        if j.get("escalation"):
            L.append(f"  - escalation: {j['escalation']['reason']}")
    L += ["", "## Evidence"]
    for e in ev:
        L.append(f"- `{e['evidence_id']}` {e['evidence_type']} sha256 `{e['sha256']}` ({e['integrity_verification_status']})")
    L += ["", "## Recovery verification", f"{inc.get('verification')}", "", "## Post-incident recommendations (proposed)"]
    for r in inc.get("recommendations", []):
        L.append(f"- [{r['area']}] {r['recommendation']} (status: {r['status']})")
    L += ["", "## Timeline"]
    for t in tl:
        L.append(f"- {t['at']} {t['actor']} {t['kind']} {t['detail']}")
    return "\n".join(L) + "\n"

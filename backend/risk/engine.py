"""Explainable weighted risk scoring for alerts and correlation groups.

score = 100 * sum(w_i * c_i) / sum(w_i), every component c_i normalised to [0, 1].
Missing inputs use the policy's neutral value and are reported in the decision trace.
Scores inform analysts; they never authorize disruptive response actions on their own.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from backend.common.util import ROOT, iso

SEV_ORDER = ["low", "medium", "high", "critical"]


class PolicyError(ValueError):
    pass


def load_policy(path: Path | None = None) -> dict:
    return json.loads((path or ROOT / "config" / "risk_policy_v1.json").read_text())


def validate_policy(p: dict) -> None:
    w = p.get("weights", {})
    expected = {"detection_severity", "detection_confidence", "asset_criticality", "identity_privilege",
                "network_exposure", "threat_intelligence", "vulnerability_exposure", "correlation_strength",
                "business_impact"}
    if set(w) != expected:
        raise PolicyError(f"weights must define exactly {sorted(expected)}")
    if any((not isinstance(v, (int, float))) or v < 0 for v in w.values()) or sum(w.values()) <= 0:
        raise PolicyError("weights must be non-negative with a positive sum")
    th = p.get("thresholds", {})
    if [th.get(k) for k in SEV_ORDER] != sorted(th.get(k, -1) for k in SEV_ORDER):
        raise PolicyError("thresholds must be monotonic low<=medium<=high<=critical")


class RiskEngine:
    def __init__(self, ctx: Any, policy: dict | None = None):
        self.ctx = ctx
        self.policy = policy or load_policy()
        validate_policy(self.policy)
        self.policy_history: list[dict] = [copy.deepcopy(self.policy)]
        self.history: dict[str, list[dict]] = {}

    def update_policy(self, new_policy: dict, actor: str, actor_roles: set[str]) -> dict:
        if "admin" not in actor_roles:
            raise PermissionError("only administrators may change the risk policy")
        validate_policy(new_policy)
        p = copy.deepcopy(new_policy)
        p["version"] = self.policy["version"] + 1
        p["changed_by"] = actor
        self.policy = p
        self.policy_history.append(copy.deepcopy(p))
        return p

    def band(self, score: float) -> str:
        th = self.policy["thresholds"]
        out = "low"
        for k in SEV_ORDER:
            if score >= th[k]:
                out = k
        return out

    def _components(self, alerts: list[dict], now: float) -> list[dict]:
        P, M = self.policy, self.policy["maps"]
        miss = P["missing_value"]
        comps: list[dict] = []

        def add(name: str, value: float | None, source: str) -> None:
            missing = value is None
            comps.append({"component": name, "value": round(miss if missing else float(value), 4),
                          "missing": missing, "source": source})

        sev = max(alerts, key=lambda a: M["severity"][a["severity"]])["severity"]
        add("detection_severity", M["severity"][sev], f"max alert severity={sev}")
        rule_conf: dict[str, float] = {}
        for a in alerts:
            rule_conf[a["rule_id"]] = max(rule_conf.get(a["rule_id"], 0), float(a["confidence"]))
        add("detection_confidence", max(rule_conf.values()), "max rule confidence (distinct rules)")
        ents: dict[str, set] = {}
        for a in alerts:
            for f, vals in a["entities"].items():
                ents.setdefault(f, set()).update(vals)
        assets = [self.ctx.asset_for(x) for x in ents.get("asset_id", set())]
        assets = [x for x in assets if x]
        add("asset_criticality", max((M["criticality"][x["criticality"]] for x in assets), default=None),
            f"assets={sorted(x['hostname'] for x in assets)[:5]}")
        idents = [self.ctx.identities.get(u) for u in ents.get("user_id", set())]
        idents = [i for i in idents if i]
        priv = None
        if idents:
            priv = max((1.0 if i.get("privileged") else M["privilege"].get(i["identity_type"], 0.3)) for i in idents)
        add("identity_privilege", priv, f"identities={sorted(i['user_id'] for i in idents)[:5]}")
        add("network_exposure", max((M["exposure"].get(x["exposure"], 0.3) for x in assets), default=None),
            "asset exposure")
        ti_hits = []
        for f in ("source_ip", "destination_ip"):
            for v in ents.get(f, set()):
                ind = self.ctx.ti.lookup_any(v, now)
                if ind:
                    ti_hits.append(ind)
        add("threat_intelligence", max((i.confidence / 100 for i in ti_hits), default=0.0),
            f"active indicators={[i.key for i in ti_hits][:3]}")
        add("vulnerability_exposure", max((self.ctx.vulns.max_cvss(x["asset_id"]) / 10 for x in assets), default=None),
            "max open CVSS on involved assets (does not imply exploitation)")
        add("correlation_strength", min(1.0, len(rule_conf) / P["correlation_saturation_rules"]),
            f"distinct rules={len(rule_conf)} (duplicates ignored)")
        depts = {x["department"] for x in assets} | {i["department"] for i in idents}
        add("business_impact", max((M["department_impact"].get(d, 0.5) for d in depts), default=None),
            f"departments={sorted(depts)}")
        return comps

    def score(self, key: str, alerts: list[dict], now: float) -> dict:
        if not alerts:
            raise ValueError("no alerts to score")
        w = self.policy["weights"]
        comps = self._components(alerts, now)
        total_w = sum(w.values())
        s = 0.0
        for c in comps:
            c["weight"] = w[c["component"]]
            c["contribution"] = round(100 * c["weight"] * c["value"] / total_w, 2)
            s += c["contribution"]
        s = round(s, 2)
        result = {"key": key, "score": s, "band": self.band(s), "policy_version": self.policy["version"],
                  "computed_at": iso(now), "components": comps,
                  "missing_inputs": [c["component"] for c in comps if c["missing"]],
                  "note": "Advisory score; does not authorize response actions."}
        hist = self.history.setdefault(key, [])
        if not hist or hist[-1]["score"] != s or hist[-1]["policy_version"] != result["policy_version"]:
            hist.append({"at": iso(now), "score": s, "band": result["band"], "policy_version": result["policy_version"]})
        result["history"] = list(hist)
        return result

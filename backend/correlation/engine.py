"""Alert-to-incident correlation (grouping) engine.

Alerts are linked when they share a *linking entity* and occur within `window` seconds of each other.
Linking entities are selected per rule category. Multi-valued entities are not used as generic links,
and the complete episode is bounded by the configured window rather than permitting unlimited transitive chaining.
Group confidence = 1 - prod(1 - c_r) over DISTINCT rules (duplicates cannot inflate it), reduced when the
group involves assets with degraded monitoring or telemetry-gap detections.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from backend.common.util import iso, stable_id

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
HOST_CATEGORIES = {"B", "C", "F", "I", "J"}
TELEMETRY_GAP_RULES = {"NX-B-018", "NX-I-081", "NX-I-082", "NX-F-060"}


@dataclass
class CorrelationConfig:
    window: int = 1800
    incident_min_severity: str = "high"
    incident_min_distinct_rules: int = 2
    telemetry_gap_penalty: float = 0.8
    ignore_entities: set[str] = field(default_factory=lambda: {"*"})


class _UF:
    def __init__(self) -> None:
        self.p: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def linking_entities(alert: dict) -> list[str]:
    ents = alert.get("entities", {})
    cat = alert.get("category")
    keys: list[str] = []
    fields = ["user_id"]
    if cat in HOST_CATEGORIES:
        fields += ["hostname", "asset_id", "workload_id"]
    if cat in ("D", "E"):
        fields += ["resource_id"]
    if cat in ("C", "G"):
        fields += ["source_ip"]
    if cat == "F":
        fields += ["workload_id"]
    for f in fields:
        values = list(dict.fromkeys(ents.get(f, [])))
        if len(values) == 1:
            keys.append(f"{f}={values[0]}")
    gk = alert.get("group_key")
    if gk and gk != "*":
        keys.append(f"gk:{alert['rule_id']}={gk}")
    return keys


class CorrelationEngine:
    def __init__(self, ctx: Any, config: CorrelationConfig | None = None):
        self.ctx = ctx
        self.cfg = config or CorrelationConfig()

    def group(self, alerts: list[dict]) -> list[dict]:
        alerts = sorted(alerts, key=lambda a: a["_first_ts"])
        uf = _UF()
        last: dict[str, tuple[str, float]] = {}
        spans: dict[str, tuple[float, float]] = {}
        source_owners: dict[str, str] = {}

        def merge(aid: str, bid: str) -> None:
            left, right = uf.find(aid), uf.find(bid)
            if left == right:
                return
            lo = min(spans[left][0], spans[right][0])
            hi = max(spans[left][1], spans[right][1])
            if hi - lo > self.cfg.window:
                return
            uf.union(left, right)
            spans[uf.find(left)] = (lo, hi)

        for a in alerts:
            aid = a["alert_id"]
            uf.find(aid)
            spans[aid] = (a["_first_ts"], a["_last_ts"])
            # Explicit shared raw evidence is stronger than a shared identity; still enforce the episode bound.
            for source in a.get("source_event_ids", []):
                if source in source_owners:
                    merge(source_owners[source], aid)
                source_owners[source] = aid
            for ent in linking_entities(a):
                if ent.split("=", 1)[-1] in self.cfg.ignore_entities:
                    continue
                prev = last.get(ent)
                if prev and a["_first_ts"] - prev[1] <= self.cfg.window:
                    merge(prev[0], aid)
                last[ent] = (aid, a["_last_ts"])
        groups: dict[str, list[dict]] = {}
        for a in alerts:
            groups.setdefault(uf.find(a["alert_id"]), []).append(a)
        return [self._summarise(g) for g in groups.values()]

    def _summarise(self, alerts: list[dict]) -> dict:
        rules: dict[str, float] = {}
        for a in alerts:
            rules[a["rule_id"]] = max(rules.get(a["rule_id"], 0.0), float(a["confidence"]))
        conf = 1.0
        for c in rules.values():
            conf *= (1 - c)
        conf = 1 - conf
        ents: dict[str, list] = {}
        for a in alerts:
            for f, vals in a["entities"].items():
                for v in vals:
                    ents.setdefault(f, [])
                    if v not in ents[f] and len(ents[f]) < 25:
                        ents[f].append(v)
        reasons = []
        degraded = [aid for aid in ents.get("asset_id", [])
                    if (self.ctx.asset_for(aid) or {}).get("monitoring_status") not in (None, "monitored")]
        gap_rules = TELEMETRY_GAP_RULES & set(rules)
        if degraded or gap_rules:
            conf *= self.cfg.telemetry_gap_penalty
            reasons.append(f"confidence x{self.cfg.telemetry_gap_penalty}: telemetry gap "
                           f"({'degraded assets ' + ','.join(degraded) if degraded else ''}"
                           f"{' gap rules ' + ','.join(sorted(gap_rules)) if gap_rules else ''})")
        sev = max((a["severity"] for a in alerts), key=lambda s: SEV_RANK[s])
        cats = sorted({a["category"] for a in alerts})
        has_corr = any(a["category"] == "J" for a in alerts)
        cand = (SEV_RANK[sev] >= SEV_RANK[self.cfg.incident_min_severity] or has_corr
                or len(rules) >= self.cfg.incident_min_distinct_rules + 1)
        if SEV_RANK[sev] >= SEV_RANK[self.cfg.incident_min_severity]:
            reasons.append(f"max severity {sev}")
        if has_corr:
            reasons.append("contains multi-source correlation detection")
        if len(rules) > 1:
            reasons.append(f"{len(rules)} distinct rules across categories {','.join(cats)}")
        first = min(a["_first_ts"] for a in alerts)
        lastt = max(a["_last_ts"] for a in alerts)
        return {"group_id": stable_id("grp", *sorted(a["alert_id"] for a in alerts)[:1]),
                "alert_ids": [a["alert_id"] for a in alerts], "rules": sorted(rules), "categories": cats,
                "entities": ents, "first_time": iso(first), "last_time": iso(lastt), "_first_ts": first,
                "_last_ts": lastt, "severity": sev, "confidence": round(conf, 4), "incident_candidate": cand,
                "reasons": reasons,
                "source_event_ids": sorted({e for a in alerts for e in a.get("source_event_ids", [])})}

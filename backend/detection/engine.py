"""Stateful streaming detection engine.

Rule kinds: single, threshold (count or distinct-count per entity within a window), sequence (ordered steps
per entity within a window), absence (missing telemetry: heartbeat gap per entity).
Multi-source correlation rules (category J) are sequence/threshold rules over *detection* events that the
engine re-injects for every newly created (non-duplicate) alert.
"""
from __future__ import annotations

import bisect
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from backend.common.util import get_field, iso, stable_id
from backend.detection.dsl import match_all, validate_where

LIFECYCLE = ["draft", "reviewed", "tested", "enabled", "monitored", "tuned", "deprecated"]
EXECUTABLE = {"enabled", "monitored", "tuned"}
ALLOWED_TRANSITIONS = {
    "draft": {"reviewed"}, "reviewed": {"tested", "draft"}, "tested": {"enabled", "draft"},
    "enabled": {"monitored", "tuned", "deprecated"}, "monitored": {"tuned", "deprecated", "enabled"},
    "tuned": {"monitored", "enabled", "deprecated"}, "deprecated": set(),
}
ENTITY_FIELDS = ["user_id", "hostname", "asset_id", "source_ip", "destination_ip", "resource_id", "workload_id",
                 "session_id", "request_id", "cloud_account", "process_id", "kubernetes_namespace", "application_id"]
HOST_ATTRIBUTED_CATEGORIES = {"B", "C", "E", "F", "G", "I"}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
REQUIRED_RULE_FIELDS = ["id", "name", "description", "kind", "severity", "confidence", "telemetry", "playbook",
                        "false_positives", "investigation", "limitations", "tests"]


class RuleError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    name: str
    kind: str
    severity: str
    confidence: float
    category: str
    where: list = field(default_factory=list)
    steps: list = field(default_factory=list)
    group_by: list = field(default_factory=list)
    threshold: int = 1
    distinct: str | None = None
    window: int = 300
    max_gap: int = 900
    suppress_seconds: int | None = None
    status: str = "enabled"
    version: int = 1
    meta: dict = field(default_factory=dict)

    @property
    def is_correlation(self) -> bool:
        return self.category == "J"

    def categories(self) -> set[str]:
        conds = list(self.where) + [c for s in self.steps for c in s]
        cats: set[str] = set()
        for c in conds:
            if c[0] == "event_category" and c[1] == "eq":
                cats.add(c[2])
            elif c[0] == "event_category" and c[1] == "in":
                cats.update(c[2])
        return cats or {"*"}


def rule_from_dict(d: dict, category: str) -> Rule:
    missing = [k for k in REQUIRED_RULE_FIELDS if k not in d]
    if missing:
        raise RuleError(f"{d.get('id')}: missing {missing}")
    if d["kind"] not in ("single", "threshold", "sequence", "absence"):
        raise RuleError(f"{d['id']}: unknown kind {d['kind']}")
    if d["severity"] not in SEVERITY_RANK:
        raise RuleError(f"{d['id']}: bad severity")
    errs = validate_where(d.get("where", []))
    for s in d.get("steps", []):
        errs += validate_where(s)
    if errs:
        raise RuleError(f"{d['id']}: {errs}")
    if d["kind"] == "sequence" and len(d.get("steps", [])) < 2:
        raise RuleError(f"{d['id']}: sequence needs >=2 steps")
    meta = {k: v for k, v in d.items() if k not in ("where", "steps", "group_by", "threshold", "distinct", "window",
                                                    "max_gap", "suppress_seconds", "status", "version")}
    return Rule(id=d["id"], name=d["name"], kind=d["kind"], severity=d["severity"], confidence=float(d["confidence"]),
                category=category, where=d.get("where", []), steps=d.get("steps", []), group_by=d.get("group_by", []),
                threshold=int(d.get("threshold", 1)), distinct=d.get("distinct"), window=int(d.get("window", 300)),
                max_gap=int(d.get("max_gap", 900)), suppress_seconds=d.get("suppress_seconds"),
                status=d.get("status", "enabled"), version=int(d.get("version", 1)), meta=meta)


def load_rules(rules_dir: Path) -> list[Rule]:
    rules: list[Rule] = []
    seen: set[str] = set()
    for p in sorted(rules_dir.glob("*.yaml")):
        doc = yaml.safe_load(p.read_text())
        cat = doc["category"]
        for d in doc["rules"]:
            r = rule_from_dict(d, cat)
            if r.id in seen:
                raise RuleError(f"duplicate rule id {r.id}")
            seen.add(r.id)
            rules.append(r)
    return rules


@dataclass
class EngineStats:
    events_processed: int = 0
    rule_evaluations: int = 0
    alerts_created: int = 0
    duplicate_merges: int = 0
    suppressed: int = 0
    late_rejected: int = 0
    detection_events_injected: int = 0


class DetectionEngine:
    def __init__(self, rules: list[Rule], ctx: Any, allowed_lateness: int = 600, include_status: set[str] | None = None,
                 max_event_ids: int = 500):
        self.ctx = ctx
        self.allowed_lateness = allowed_lateness
        self.include_status = include_status or EXECUTABLE
        self.rules = {r.id: r for r in rules}
        self.max_event_ids = max_event_ids
        self.index: dict[str, list[Rule]] = {}
        self._reindex()
        self.state: dict[str, dict[str, list]] = {}
        self.last_seen: dict[str, dict[str, float]] = {}
        self.absence_alerted: dict[str, dict[str, float]] = {}
        self.alerts: dict[str, dict] = {}
        self.open_by_key: dict[tuple, str] = {}
        self.suppressions: list[dict] = []
        self.watermark = 0.0
        self.stream_start: float | None = None
        self.stats = EngineStats()
        self.latencies: list[float] = []

    def _reindex(self) -> None:
        self.index = {}
        for r in self.rules.values():
            if r.status not in self.include_status:
                continue
            for c in r.categories():
                self.index.setdefault(c, []).append(r)

    def set_status(self, rule_id: str, status: str) -> None:
        r = self.rules[rule_id]
        if status not in ALLOWED_TRANSITIONS[r.status]:
            raise RuleError(f"illegal lifecycle transition {r.status} -> {status}")
        r.status = status
        self._reindex()

    def add_suppression(self, rule_id: str, field_name: str, value: Any, until: float, by: str, reason: str) -> dict:
        s = {"rule_id": rule_id, "field": field_name, "value": value, "until": until, "by": by, "reason": reason}
        self.suppressions.append(s)
        return s

    # ------------------------------------------------------------------
    def _key(self, rule: Rule, ev: dict) -> str | None:
        if not rule.group_by:
            return "*"
        vals = [get_field(ev, g) for g in rule.group_by]
        if any(v in (None, "") for v in vals):
            return None
        return "|".join(str(v) for v in vals)

    def process(self, ev: dict) -> list[dict]:
        t0 = time.perf_counter()
        ts = ev["_ts"]
        if self.stream_start is None:
            self.stream_start = ts
        late = ts < self.watermark - self.allowed_lateness
        self.watermark = max(self.watermark, ts)
        self.stats.events_processed += 1
        new_alerts: list[dict] = []
        cat = ev.get("event_category")
        candidates = self.index.get(cat, []) + self.index.get("*", [])
        for rule in candidates:
            if rule.is_correlation != (cat == "detection"):
                continue
            self.stats.rule_evaluations += 1
            a = self._eval(rule, ev, ts, late)
            if a:
                new_alerts.append(a)
        # re-inject new non-correlation alerts as detection events (drives category J rules)
        for a in list(new_alerts):
            if not self.rules[a["rule_id"]].is_correlation:
                det = self._detection_event(a)
                self.stats.detection_events_injected += 1
                new_alerts.extend(self.process(det))
        self.latencies.append(time.perf_counter() - t0)
        return new_alerts

    def _eval(self, rule: Rule, ev: dict, ts: float, late: bool) -> dict | None:
        if rule.kind == "single":
            if match_all(rule.where, ev, self.ctx):
                return self._emit(rule, self._key(rule, ev) or "*", [ev], ts)
            return None
        if rule.kind == "absence":
            if match_all(rule.where, ev, self.ctx):
                key = self._key(rule, ev)
                if key:
                    ls = self.last_seen.setdefault(rule.id, {})
                    prev = ls.get(key)
                    ls[key] = max(prev or ts, ts)
                    if prev is not None and ts - prev > rule.max_gap:
                        return self._emit(rule, key, [ev], ts, extra={"gap_seconds": round(ts - prev)})
            return None
        key = self._key(rule, ev)
        if key is None:
            return None
        if rule.kind == "threshold":
            if not match_all(rule.where, ev, self.ctx):
                return None
            if late:
                self.stats.late_rejected += 1
                return None
            buf = self.state.setdefault(rule.id, {}).setdefault(key, [])
            dval = get_field(ev, rule.distinct) if rule.distinct else None
            bisect.insort(buf, (ts, ev["event_id"], dval, _evref(ev)))
            horizon = self.watermark - rule.window - self.allowed_lateness
            while buf and buf[0][0] < horizon:
                buf.pop(0)
            lo = ts - rule.window
            window = [b for b in buf if lo <= b[0] <= ts + rule.window and abs(b[0] - ts) <= rule.window]
            # evaluate the window ending at the latest event that includes this event
            end = max(b[0] for b in window)
            window = [b for b in window if end - rule.window <= b[0] <= end]
            count = len({b[2] for b in window if b[2] is not None}) if rule.distinct else len(window)
            if count >= rule.threshold:
                return self._emit(rule, key, [b[3] for b in window], end, extra={"count": count})
            return None
        if rule.kind == "sequence":
            steps = [i for i, s in enumerate(rule.steps) if match_all(s, ev, self.ctx)]
            if not steps:
                return None
            if late:
                self.stats.late_rejected += 1
                return None
            buf = self.state.setdefault(rule.id, {}).setdefault(key, [])
            bisect.insort(buf, (ts, ev["event_id"], tuple(steps), _evref(ev)))
            horizon = self.watermark - rule.window - self.allowed_lateness
            while buf and buf[0][0] < horizon:
                buf.pop(0)
            chain = _find_sequence(buf, len(rule.steps), rule.window, ev["event_id"])
            if chain:
                return self._emit(rule, key, [c[3] for c in chain], chain[-1][0])
            return None
        return None

    def flush(self, now: float) -> list[dict]:
        """Evaluate absence rules at time `now` (missing telemetry since last heartbeat)."""
        out = []
        for rule in self.rules.values():
            if rule.kind != "absence" or rule.status not in self.include_status:
                continue
            alerted = self.absence_alerted.setdefault(rule.id, {})
            for key, last in self.last_seen.get(rule.id, {}).items():
                if now - last > rule.max_gap and alerted.get(key) != last:
                    alerted[key] = last
                    ev_like = {"event_id": stable_id("gap", rule.id, key, last), "_ts": now,
                               "event_time": iso(now), **_key_fields(rule, key)}
                    out.append(self._emit(rule, key, [ev_like], now, extra={"gap_seconds": round(now - last)}))
        return [a for a in out if a]

    # ------------------------------------------------------------------
    def _suppressed(self, rule: Rule, events: list[dict], ts: float) -> bool:
        for s in self.suppressions:
            if s["rule_id"] == rule.id and ts < s["until"] and any(e.get(s["field"]) == s["value"] for e in events):
                return True
        return False

    def _emit(self, rule: Rule, key: str, events: list[dict], ts: float, extra: dict | None = None) -> dict | None:
        if self._suppressed(rule, events, ts):
            self.stats.suppressed += 1
            return None
        dk = (rule.id, key)
        suppress = rule.suppress_seconds if rule.suppress_seconds is not None else max(rule.window, 3600)
        existing_id = self.open_by_key.get(dk)
        if existing_id:
            a = self.alerts[existing_id]
            if ts - a["_last_ts"] <= suppress:
                ids = set(a["event_ids"])
                fresh = [e for e in events if e["event_id"] not in ids]
                a["duplicate_count"] += 1
                a["event_ids"] = (a["event_ids"] + [e["event_id"] for e in fresh])[: self.max_event_ids]
                a["source_event_ids"] = sorted(set(a["source_event_ids"]) | _source_ids(fresh))[: self.max_event_ids]
                a["_last_ts"] = max(a["_last_ts"], ts)
                a["last_time"] = iso(a["_last_ts"])
                self.stats.duplicate_merges += 1
                return None
        first_ts = min(e.get("_ts", ts) for e in events)
        aid = stable_id("alr", rule.id, key, round(first_ts, 3))
        ents: dict[str, list] = {}
        for e in events:
            for f in ENTITY_FIELDS:
                if e.get(f) not in (None, ""):
                    ents.setdefault(f, [])
                    if e[f] not in ents[f]:
                        ents[f].append(e[f])
        alert = {"alert_id": aid, "rule_id": rule.id, "rule_name": rule.name, "rule_version": rule.version,
                 "category": rule.category, "severity": rule.severity, "confidence": rule.confidence,
                 "group_key": key, "entities": ents, "event_ids": [e["event_id"] for e in events][: self.max_event_ids],
                 "source_event_ids": sorted(_source_ids(events))[: self.max_event_ids],
                 "first_time": iso(first_ts), "last_time": iso(ts), "_first_ts": first_ts, "_last_ts": ts,
                 "detected_at_watermark": iso(self.watermark), "attack": rule.meta.get("attack", []),
                 "playbook": rule.meta.get("playbook"), "duplicate_count": 0, "status": "new",
                 "verification_class": _vclass(events), "details": extra or {}}
        self.alerts[aid] = alert
        self.open_by_key[dk] = aid
        self.stats.alerts_created += 1
        return alert

    def _detection_event(self, a: dict) -> dict:
        ev = {"event_id": stable_id("det", a["alert_id"]), "schema_version": "1.0", "event_time": a["last_time"],
              "_ts": a["_last_ts"], "event_source": "nexus_detection", "event_category": "detection",
              "event_type": "alert", "action": "alert", "rule_id": a["rule_id"], "severity": a["severity"],
              "confidence": a["confidence"], "verification_class": a["verification_class"],
              "attributes": {"alert_id": a["alert_id"], "source_event_ids": a["source_event_ids"],
                             "rule_category": a["category"]}}
        host_centric = a["category"] in HOST_ATTRIBUTED_CATEGORIES
        for f in ("user_id", "hostname", "asset_id", "source_ip", "resource_id", "workload_id"):
            if f in ("hostname", "asset_id") and not host_centric:
                continue  # identity/data alerts: the logging host (e.g. a DC) is not the affected asset
            if a["entities"].get(f):
                ev[f] = a["entities"][f][0]
        if ev.get("asset_id"):
            asset = self.ctx.asset_for(ev["asset_id"])
            if asset:
                ev["asset_criticality"] = asset["criticality"]
        return ev


def _evref(ev: dict) -> dict:
    keep = {f: ev[f] for f in ENTITY_FIELDS if ev.get(f) not in (None, "")}
    keep.update(event_id=ev["event_id"], _ts=ev["_ts"], verification_class=ev.get("verification_class"))
    if ev.get("event_category") == "detection":
        keep["_src"] = ev.get("attributes", {}).get("source_event_ids", [])
    return keep


def _source_ids(events: list[dict]) -> set[str]:
    out: set[str] = set()
    for e in events:
        src = e.get("_src")
        if src is None and e.get("event_category") == "detection":
            src = e.get("attributes", {}).get("source_event_ids", [])
        if src is not None:
            out.update(src)
        else:
            out.add(e["event_id"])
    return out


def _vclass(events: list[dict]) -> str:
    classes = {e.get("verification_class") for e in events if e.get("verification_class")}
    if len(classes) == 1:
        return classes.pop()
    return "SIMULATED" if "SIMULATED" in classes else (sorted(classes)[0] if classes else "SIMULATED")


def _key_fields(rule: Rule, key: str) -> dict:
    if not rule.group_by or key == "*":
        return {}
    return dict(zip(rule.group_by, key.split("|"), strict=False))


def _find_sequence(buf: list, n: int, window: int, must_include: str) -> list | None:
    """Find an ordered chain step0 < step1 < ... within `window` seconds that includes `must_include`.
    Greedy latest-start dynamic programme: keeps, per step, the chain with the latest possible start."""
    best: list[tuple | None] = [None] * n
    found = None
    for entry in buf:
        ts, eid, steps, ref = entry
        for k in sorted(steps, reverse=True):
            if k == 0:
                if best[0] is None or ts >= best[0][0]:
                    best[0] = (ts, [entry])
            elif best[k - 1] is not None and all(c[1] != eid for c in best[k - 1][1]) \
                    and best[k - 1][1][-1][0] <= ts:
                cand = (best[k - 1][0], best[k - 1][1] + [entry])
                if best[k] is None or cand[0] >= best[k][0]:
                    best[k] = cand
        if best[n - 1] is not None and ts - best[n - 1][0] <= window:
            chain = best[n - 1][1]
            if any(c[1] == must_include for c in chain) and chain[-1][0] - chain[0][0] <= window:
                found = chain
    return found

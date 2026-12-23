"""Executable positive/negative validation for every detection rule.

Each rule carries fixture events in its YAML `tests` block. Fixtures are expanded (repeat, spacing,
field variation), given ids/timestamps, enriched with inventory context and schema-validated, then
processed by a fresh DetectionEngine containing only the rule under test.
Expected outcome: positive -> at least one alert for the rule; negative -> none.
"""
from __future__ import annotations

import copy
from typing import Any

from backend.common.util import iso, parse_time, stable_id
from backend.context import Context
from backend.detection.engine import LIFECYCLE, DetectionEngine, Rule
from backend.normalization.schema import validate

BASE_TS = parse_time("2026-11-02T14:00:00Z")  # a Monday, within business hours


class FixtureError(ValueError):
    pass


def load_fixture_intel(ctx: Context) -> None:
    """Synthetic indicators/findings shared by rule tests (clearly fictional, RFC 5737 addresses)."""
    t = BASE_TS
    ctx.ti.upsert("ip", "198.51.100.66", 90, "fixture:synthetic-feed", t - 86400, expires=t + 30 * 86400)
    ctx.ti.upsert("domain", "c2-beacon.example", 85, "fixture:synthetic-feed", t - 86400, expires=t + 30 * 86400)
    ctx.ti.upsert("ip", "198.51.100.77", 30, "fixture:low-confidence", t - 86400, expires=t + 30 * 86400)
    ctx.ti.upsert("ip", "198.51.100.88", 95, "fixture:expired", t - 90 * 86400, expires=t - 86400)
    ctx.vulns.import_nuclei_jsonl([{"template-id": "CVE-2024-3400", "host": "srv-app-01", "ip": "10.20.0.11",
                                    "timestamp": iso(t - 7 * 86400),
                                    "info": {"name": "Fixture critical RCE", "severity": "critical",
                                             "classification": {"cve-id": ["cve-2024-3400"], "cvss-score": 9.8}}}])


def expand(specs: list[dict], ctx: Context, tag: str) -> list[dict]:
    out: list[dict] = []
    cursor = BASE_TS
    for si, spec in enumerate(specs):
        spec = copy.deepcopy(spec)
        n = int(spec.pop("_n", 1))
        every = float(spec.pop("_every", 10))
        at = spec.pop("_at", None)
        vary: dict[str, Any] = spec.pop("_vary", {})
        if at is not None:
            cursor = BASE_TS + float(at)
        for i in range(n):
            ev = copy.deepcopy(spec)
            for k, start in vary.items():
                ev[k] = start + i
            for k, v in list(ev.items()):
                if isinstance(v, str) and v.startswith("_asset:"):
                    ev[k] = ctx.resolve_asset_id(v[7:])
            ev["event_id"] = stable_id("fx", tag, si, i)
            ev["schema_version"] = "1.0"
            ev["event_source"] = "fixture"
            ev["verification_class"] = "CONTRACT_TESTED"
            ev["_ts"] = cursor
            ev["event_time"] = iso(cursor)
            ev = ctx.enrich(ev)
            errs = validate(ev)
            if errs:
                raise FixtureError(f"{tag}: fixture event invalid: {errs}")
            out.append(ev)
            cursor += every
    return out


def run_rule_case(rule: Rule, ctx: Context, case: str) -> dict:
    tests = rule.meta["tests"]
    events = expand(tests[case], ctx, f"{rule.id}:{case}")
    r = copy.deepcopy(rule)
    r.status = "enabled"
    eng = DetectionEngine([r], ctx, include_status=set(LIFECYCLE))
    alerts: list[dict] = []
    for ev in sorted(events, key=lambda e: e["_ts"]):
        alerts.extend(a for a in eng.process(ev) if a["rule_id"] == rule.id)
    flush_at = tests.get(f"flush_{case}")
    if flush_at is not None:
        alerts.extend(a for a in eng.flush(BASE_TS + float(flush_at)) if a["rule_id"] == rule.id)
    fired = len(alerts) > 0
    expected = case == "positive"
    return {"rule_id": rule.id, "case": case, "events": len(events), "alerts": len(alerts),
            "expected_fire": expected, "fired": fired, "passed": fired == expected}

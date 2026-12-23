"""Condition DSL used by detection rules and hunts.

A condition is [field, op, value]. `field` may be a dotted path, a list of paths (compared as a tuple),
or prefixed with `asset.` / `identity.` to read inventory context for the event's asset/user.
"""
from __future__ import annotations

import re
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from backend.common.util import get_field

OPS = {"eq", "ne", "in", "nin", "gt", "gte", "lt", "lte", "contains", "startswith", "regex", "exists",
       "missing", "in_ref", "nin_ref", "not_approved", "startswith_ref", "nin_baseline", "ne_baseline",
       "outside_hours", "ioc", "vuln_gte", "nin_ref_map", "true", "any", "not_suffix_ref"}


class DSLError(ValueError):
    pass


@lru_cache(maxsize=512)
def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.I)


def get_value(ev: dict, field: Any, ctx: Any) -> Any:
    if isinstance(field, list):
        return tuple(get_value(ev, f, ctx) for f in field)
    if field.startswith("asset."):
        a = ctx.asset_for(ev.get("asset_id")) if ctx else None
        return a.get(field[6:]) if a else None
    if field.startswith("identity."):
        i = ctx.identities.get(ev.get("user_id") or "") if ctx else None
        return i.get(field[9:]) if i else None
    return get_field(ev, field)


def _ts(ev: dict) -> float:
    t = ev.get("_ts")
    if t is None:
        from backend.common.util import parse_time
        t = parse_time(ev["event_time"])
    return t


def check(cond: list, ev: dict, ctx: Any) -> bool:
    field, op, val = cond[0], cond[1], (cond[2] if len(cond) > 2 else None)
    if op == "true":
        return True
    if op == "any":  # val = list of conditions; true if any holds (OR)
        return any(check(c, ev, ctx) for c in val)
    v = get_value(ev, field, ctx)
    if op == "exists":
        return v not in (None, "")
    if op == "missing":
        return v in (None, "")
    if op == "not_approved":
        return v in (None, "") or v not in ctx.refs.get(val, set())
    if v is None or (isinstance(v, tuple) and any(x is None for x in v)):
        return False
    if op == "eq":
        return v == val
    if op == "ne":
        return v != val
    if op == "in":
        return v in val
    if op == "nin":
        return v not in val
    if op in ("gt", "gte", "lt", "lte"):
        try:
            fv = float(v)
        except (TypeError, ValueError):
            return False
        return {"gt": fv > val, "gte": fv >= val, "lt": fv < val, "lte": fv <= val}[op]
    if op == "contains":
        return (val in v) if isinstance(v, (list, tuple)) else str(val).lower() in str(v).lower()
    if op == "startswith":
        return str(v).lower().startswith(str(val).lower())
    if op == "regex":
        return bool(_rx(val).search(str(v)))
    if op == "in_ref":
        return v in ctx.refs.get(val, set())
    if op == "nin_ref":
        return v not in ctx.refs.get(val, set())
    if op == "not_suffix_ref":  # domain not equal to / not a subdomain of any approved domain
        d = str(v).lower().rstrip(".")
        return not any(d == s or d.endswith("." + s) for s in ctx.refs.get(val, set()))
    if op == "startswith_ref":
        return any(str(v).startswith(p) for p in ctx.refs.get(val, set()))
    if op == "nin_baseline":  # val = [baseline_name, key_field]; unknown key -> no judgement (False)
        base = ctx.baselines.get(val[0], {}).get(get_field(ev, val[1]))
        return base is not None and v not in base
    if op == "ne_baseline":
        base = ctx.baselines.get(val[0], {}).get(get_field(ev, val[1]))
        return base is not None and v != base
    if op == "outside_hours":  # field = key field (user_id); val = baseline name
        hours = ctx.baselines.get(val or "user_hours", {}).get(v)
        if not hours:
            return False
        h = datetime.fromtimestamp(_ts(ev), tz=UTC).hour
        return not (hours[0] <= h < hours[1])
    if op == "ioc":  # val = {"type": "ip", "min_confidence": 50}
        return ctx.ti.lookup(val["type"], v, _ts(ev), val.get("min_confidence", 0)) is not None
    if op == "vuln_gte":
        return ctx.vulns.max_cvss(v) >= float(val)
    if op == "nin_ref_map":  # val = [ref_name, key_field]: v not in ref[key]
        allowed = ctx.refs.get(val[0], {}).get(get_field(ev, val[1]))
        return allowed is not None and v not in allowed
    raise DSLError(f"unknown operator {op}")


def match_all(where: list, ev: dict, ctx: Any) -> bool:
    for c in where:
        if not check(c, ev, ctx):
            return False
    return True


def validate_where(where: list) -> list[str]:
    errs = []
    if not isinstance(where, list):
        return ["where must be a list"]
    for c in where:
        if not isinstance(c, list) or len(c) < 2:
            errs.append(f"bad condition {c!r}")
        elif c[1] not in OPS:
            errs.append(f"unknown operator {c[1]!r}")
        elif c[1] == "any":
            errs += validate_where(c[2])
    return errs

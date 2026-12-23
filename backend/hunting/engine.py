"""Threat hunting: version-controlled hunts (hunting/queries/*.yaml) executed over the normalized event store,
plus translation of each hunt to OpenSearch Query DSL (translation is generated, not executed against a live
OpenSearch cluster in this build)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from backend.common.util import get_field, iso
from backend.detection.dsl import match_all, validate_where

REQUIRED = ["id", "name", "category", "hypothesis", "data_sources", "where", "expected", "limitations",
            "interpretation", "follow_up", "version"]
NON_TRANSLATABLE = {"nin_baseline", "ne_baseline", "outside_hours", "ioc", "vuln_gte", "nin_ref_map", "any",
                    "not_suffix_ref"}


class HuntError(ValueError):
    pass


def load_hunts(path: Path) -> list[dict]:
    hunts = []
    for p in sorted(path.glob("*.yaml")):
        for h in yaml.safe_load(p.read_text())["hunts"]:
            missing = [k for k in REQUIRED if k not in h]
            if missing:
                raise HuntError(f"{h.get('id')}: missing {missing}")
            errs = validate_where(h["where"])
            if errs:
                raise HuntError(f"{h['id']}: {errs}")
            hunts.append(h)
    ids = [h["id"] for h in hunts]
    if len(ids) != len(set(ids)):
        raise HuntError("duplicate hunt ids")
    return hunts


def run_hunt(hunt: dict, events: list[dict], ctx: Any, limit: int = 50) -> dict:
    groups: dict[str, dict] = {}
    gb = hunt.get("group_by", [])
    matched = 0
    for ev in events:
        if not match_all(hunt["where"], ev, ctx):
            continue
        matched += 1
        key = "|".join(str(get_field(ev, g)) for g in gb) if gb else "*"
        g = groups.setdefault(key, {"key": key, "count": 0, "first": ev["_ts"], "last": ev["_ts"], "sample_event_ids": [],
                                    "distinct": set()})
        g["count"] += 1
        g["first"] = min(g["first"], ev["_ts"])
        g["last"] = max(g["last"], ev["_ts"])
        if hunt.get("distinct"):
            g["distinct"].add(str(get_field(ev, hunt["distinct"])))
        if len(g["sample_event_ids"]) < 5:
            g["sample_event_ids"].append(ev["event_id"])
    rows = []
    for g in groups.values():
        metric = len(g["distinct"]) if hunt.get("distinct") else g["count"]
        if metric < hunt.get("having_min", 1):
            continue
        rows.append({"key": g["key"], "count": g["count"], "metric": metric, "first_seen": iso(g["first"]),
                     "last_seen": iso(g["last"]), "sample_event_ids": g["sample_event_ids"]})
    rows.sort(key=lambda r: -r["metric"])
    return {"hunt_id": hunt["id"], "version": hunt["version"], "matched_events": matched, "result_rows": len(rows),
            "rows": rows[:limit], "truncated": len(rows) > limit}


def to_opensearch(hunt: dict, ctx: Any) -> dict:
    must, must_not, post = [], [], []
    for c in hunt["where"]:
        field, op, val = c[0], c[1], (c[2] if len(c) > 2 else None)
        if isinstance(field, list) or op in NON_TRANSLATABLE or str(field).startswith(("asset.", "identity.")):
            post.append(c)
            continue
        if op == "eq":
            must.append({"term": {field: val}})
        elif op == "ne":
            must_not.append({"term": {field: val}})
        elif op == "in":
            must.append({"terms": {field: val}})
        elif op == "nin":
            must_not.append({"terms": {field: val}})
        elif op in ("gt", "gte", "lt", "lte"):
            must.append({"range": {field: {op: val}}})
        elif op == "contains":
            must.append({"wildcard": {field: f"*{val}*"}})
        elif op == "startswith":
            must.append({"prefix": {field: val}})
        elif op == "regex":
            must.append({"regexp": {field: val}})
        elif op == "exists":
            must.append({"exists": {"field": field}})
        elif op == "missing":
            must_not.append({"exists": {"field": field}})
        elif op in ("in_ref", "nin_ref", "not_approved", "startswith_ref"):
            vals = sorted(str(v) for v in ctx.refs.get(val, []))
            if op == "in_ref":
                must.append({"terms": {field: vals}})
            elif op == "startswith_ref":
                must.append({"bool": {"should": [{"prefix": {field: v}} for v in vals], "minimum_should_match": 1}})
            else:
                must_not.append({"terms": {field: vals}})
        else:
            post.append(c)
    q: dict[str, Any] = {"query": {"bool": {"filter": must, "must_not": must_not}}, "size": 0}
    if hunt.get("group_by"):
        q["aggs"] = {"by_key": {"multi_terms" if len(hunt["group_by"]) > 1 else "terms":
                                ({"terms": [{"field": g} for g in hunt["group_by"]]} if len(hunt["group_by"]) > 1
                                 else {"field": hunt["group_by"][0]}) | {"min_doc_count": hunt.get("having_min", 1),
                                                                          "size": 100}}}
    return {"index": "nexus-events-*", "body": q, "post_filter_in_nexus": post,
            "fully_translatable": not post, "verification_class": "NOT_RUN"}

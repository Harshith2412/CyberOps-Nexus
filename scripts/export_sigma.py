"""Export portable Nexus single-event rules to Sigma and validate each with pySigma (LIVE_LOCAL).
Rules that depend on Nexus context (inventory refs, baselines, intel, stateful windows) are skipped and listed."""
from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.detection.engine import load_rules  # noqa: E402

MOD = {"eq": "", "in": "", "contains": "|contains", "startswith": "|startswith", "regex": "|re", "gt": "|gt",
       "gte": "|gte", "lt": "|lt", "lte": "|lte"}


def convert(r):
    if r.kind != "single":
        return None, "stateful"
    sel, flt, cat = {}, {}, None
    for c in r.where:
        f, op, v = c[0], c[1], c[2] if len(c) > 2 else None
        if isinstance(f, list) or op not in (*MOD, "ne", "nin", "exists"):
            return None, f"context-dependent operator {op}"
        if f == "event_category" and op == "eq":
            cat = v
            continue
        if op == "exists":
            sel[f"{f}|exists"] = True
        elif op in ("ne", "nin"):
            flt[f] = v
        else:
            sel[f + MOD[op]] = v
    cond = "selection and not filter" if flt else "selection"
    doc = {"title": r.name, "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"nexus:{r.id}")), "status": "experimental",
           "description": r.meta["description"], "references": [f"nexus:{r.id}"], "author": "CyberOps Nexus",
           "date": "2026-11-01", "tags": [f"attack.{t.lower()}" for t in r.meta.get("attack", [])],
           "logsource": {"product": "nexus_ncse", "category": cat or "any"},
           "detection": {"selection": sel or {"event_category": cat}, **({"filter": flt} if flt else {}), "condition": cond},
           "falsepositives": [r.meta["false_positives"]], "level": r.severity}
    return doc, None


def main():
    from sigma.rule import SigmaRule
    out = ROOT / "detections" / "sigma"
    out.mkdir(parents=True, exist_ok=True)
    validated, skipped, failed = 0, {}, {}
    for r in load_rules(ROOT / "detections" / "rules"):
        doc, why = convert(r)
        if not doc:
            skipped[r.id] = why
            continue
        text = yaml.safe_dump(doc, sort_keys=False)
        try:
            SigmaRule.from_yaml(text)
        except Exception as exc:  # noqa: BLE001
            failed[r.id] = str(exc)
            continue
        (out / f"{r.id}.yml").write_text(text)
        validated += 1
    res = {"validated": validated, "skipped": len(skipped), "failed": failed, "skipped_reasons": skipped,
           "verification_class": "LIVE_LOCAL (pySigma parse/validate); no SIEM backend conversion executed"}
    (out / "EXPORT_REPORT.json").write_text(json.dumps(res, indent=2))
    print(json.dumps({k: res[k] for k in ("validated", "skipped", "failed")}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

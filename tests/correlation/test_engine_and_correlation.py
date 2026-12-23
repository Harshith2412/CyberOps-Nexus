import copy
from pathlib import Path

import pytest

from backend.common.util import ROOT
from backend.correlation.engine import CorrelationConfig, CorrelationEngine
from backend.detection.engine import DetectionEngine, RuleError, load_rules
from tests.conftest import mk

RULES = {r.id: r for r in load_rules(Path(ROOT / "detections" / "rules"))}


def eng(ctx, *ids, **kw):
    return DetectionEngine([copy.deepcopy(RULES[i]) for i in ids], ctx, **kw)


def fail(ctx, i, t, user="alice.ng", ip="10.10.0.11"):
    return mk(ctx, i, t, event_category="authentication", event_type="logon", outcome="failure", user_id=user,
              source_ip=ip, hostname="DC-01")


def succ(ctx, i, t, user="alice.ng", ip="10.10.0.11"):
    return mk(ctx, i, t, event_category="authentication", event_type="logon", outcome="success", user_id=user,
              source_ip=ip, hostname="DC-01")


def run(e, evs):
    out = []
    for ev in evs:
        out += e.process(ev)
    return out


def test_threshold_boundary_exact(ctx):
    e = eng(ctx, "NX-A-001")
    assert run(e, [fail(ctx, i, i * 10) for i in range(4)]) == []
    assert len(run(e, [fail(ctx, 4, 40)])) == 1


def test_threshold_window_boundary(ctx):
    e = eng(ctx, "NX-A-001")  # 5 in 300s
    assert run(e, [fail(ctx, i, i * 76) for i in range(5)]) == []  # spans 304s


def test_out_of_order_events_still_counted(ctx):
    e = eng(ctx, "NX-A-001")
    evs = [fail(ctx, i, i * 10) for i in range(5)]
    assert len(run(e, [evs[4], evs[0], evs[3], evs[1], evs[2]])) == 1


def test_late_events_beyond_lateness_rejected(ctx):
    e = eng(ctx, "NX-A-001", allowed_lateness=60)
    run(e, [fail(ctx, 99, 5000, user="bruno.silva")])
    assert run(e, [fail(ctx, i, i * 10) for i in range(5)]) == []
    assert e.stats.late_rejected == 5


def test_duplicate_matches_merge_into_one_alert(ctx):
    e = eng(ctx, "NX-A-001")
    alerts = run(e, [fail(ctx, i, i * 10) for i in range(12)])
    assert len(alerts) == 1 and e.stats.duplicate_merges >= 7
    a = list(e.alerts.values())[0]
    assert len(set(a["event_ids"])) == 12


def test_sequence_requires_order(ctx):
    e = eng(ctx, "NX-A-003")
    assert run(e, [succ(ctx, 0, 0, ip="203.0.113.5")] + [fail(ctx, i, 10 + i, ip="203.0.113.5") for i in range(1, 6)]) == []


def test_sequence_outside_window_not_matched(ctx):
    e = eng(ctx, "NX-A-003")
    evs = [fail(ctx, i, i * 10) for i in range(5)] + [succ(ctx, 9, 700)]
    assert run(e, evs) == []


def test_sequence_within_window_matched(ctx):
    e = eng(ctx, "NX-A-003")
    assert len(run(e, [fail(ctx, i, i * 10) for i in range(5)] + [succ(ctx, 9, 200)])) == 1


def test_distinct_threshold_counts_unique_values_only(ctx):
    e = eng(ctx, "NX-A-002")
    assert run(e, [fail(ctx, i, i, user="alice.ng", ip="203.0.113.9") for i in range(10)]) == []


def test_suppression_blocks_alert_until_expiry(ctx):
    e = eng(ctx, "NX-A-008")
    e.add_suppression("NX-A-008", "user_id", "alice.ng", until=mk(ctx, 0, 0, event_category="telemetry",
                      event_type="heartbeat", asset_id="AST-x")["_ts"] + 100, by="admin", reason="travel")
    assert run(e, [succ(ctx, 0, 10, ip="203.0.113.50")]) == [] and e.stats.suppressed == 1
    assert len(run(e, [succ(ctx, 1, 200, ip="203.0.113.51")])) == 1


def test_lifecycle_transitions_enforced(ctx):
    e = eng(ctx, "NX-A-008")
    with pytest.raises(RuleError):
        e.set_status("NX-A-008", "draft")
    e.set_status("NX-A-008", "deprecated")
    assert run(e, [succ(ctx, 0, 10, ip="203.0.113.50")]) == []


def test_absence_rule_flush(ctx):
    e = eng(ctx, "NX-I-082")
    hb = [mk(ctx, i, i * 300, event_category="telemetry", event_type="heartbeat", hostname="srv-app-01",
             attributes={"sensor": "edr"}) for i in range(3)]
    run(e, hb)
    assert e.flush(hb[-1]["_ts"] + 600) == []
    assert len(e.flush(hb[-1]["_ts"] + 1000)) == 1
    assert e.flush(hb[-1]["_ts"] + 2000) == []  # alert once per gap


def test_correlation_rule_fires_from_reinjected_alerts(ctx):
    e = eng(ctx, "NX-A-003", "NX-A-005", "NX-J-091")
    evs = [fail(ctx, i, i * 10, user="chen.wei", ip="203.0.113.5") for i in range(5)] + \
          [succ(ctx, 6, 60, user="chen.wei", ip="203.0.113.5"),
           mk(ctx, 7, 600, event_category="iam", event_type="group_member_added", action="add", user_id="chen.wei",
              hostname="DC-01", attributes={"group": "Domain Admins", "scope": "domain"})]
    rules = {a["rule_id"] for a in run(e, evs)}
    assert {"NX-A-003", "NX-A-005", "NX-J-091"} <= rules
    j = [a for a in e.alerts.values() if a["rule_id"] == "NX-J-091"][0]
    assert set(j["source_event_ids"]) <= {ev["event_id"] for ev in evs}


def test_duplicate_alerts_do_not_feed_correlation_twice(ctx):
    e = eng(ctx, "NX-A-001", "NX-J-100")
    run(e, [fail(ctx, i, i * 5) for i in range(20)])
    assert e.stats.detection_events_injected == 1


def _alert(e_ctx, aid, rule, cat, t, sev="high", conf=0.7, **ents):
    return {"alert_id": aid, "rule_id": rule, "category": cat, "severity": sev, "confidence": conf, "_first_ts": t,
            "_last_ts": t, "first_time": "x", "last_time": "x", "group_key": "*", "source_event_ids": [aid],
            "entities": {k: [v] for k, v in ents.items()}}


def test_related_alerts_grouped_and_unrelated_kept_apart(ctx):
    ce = CorrelationEngine(ctx)
    al = [_alert(ctx, "a1", "NX-A-001", "A", 0, user_id="alice.ng"), _alert(ctx, "a2", "NX-A-005", "A", 100, user_id="alice.ng"),
          _alert(ctx, "a3", "NX-A-008", "A", 50, user_id="bruno.silva")]
    groups = {tuple(sorted(g["alert_ids"])) for g in ce.group(al)}
    assert ("a1", "a2") in groups and ("a3",) in groups


def test_correlation_window_respected(ctx):
    ce = CorrelationEngine(ctx, CorrelationConfig(window=600))
    al = [_alert(ctx, "a1", "NX-A-001", "A", 0, user_id="alice.ng"), _alert(ctx, "a2", "NX-A-005", "A", 5000, user_id="alice.ng")]
    assert len(ce.group(al)) == 2


def test_identity_alerts_not_linked_through_domain_controller(ctx):
    ce = CorrelationEngine(ctx)
    al = [_alert(ctx, "a1", "NX-A-001", "A", 0, user_id="alice.ng", hostname="DC-01"),
          _alert(ctx, "a2", "NX-A-004", "A", 10, user_id="former.employee", hostname="DC-01")]
    assert len(ce.group(al)) == 2


def test_duplicate_rule_alerts_do_not_inflate_confidence(ctx):
    ce = CorrelationEngine(ctx)
    one = ce.group([_alert(ctx, "a1", "NX-A-001", "A", 0, conf=0.6, user_id="alice.ng")])[0]["confidence"]
    many = ce.group([_alert(ctx, f"a{i}", "NX-A-001", "A", i, conf=0.6, user_id="alice.ng") for i in range(5)])[0]["confidence"]
    assert one == many


def test_missing_telemetry_reduces_confidence(ctx):
    ce = CorrelationEngine(ctx)
    degraded = ctx.resolve_asset_id("srv-build-01")
    healthy = ctx.resolve_asset_id("srv-app-01")
    a = ce.group([_alert(ctx, "a1", "NX-B-011", "B", 0, asset_id=healthy)])[0]["confidence"]
    b = ce.group([_alert(ctx, "a2", "NX-B-011", "B", 0, asset_id=degraded)])[0]["confidence"]
    assert b < a


def test_incident_candidate_rules(ctx):
    ce = CorrelationEngine(ctx)
    low = ce.group([_alert(ctx, "a1", "NX-C-025", "C", 0, sev="low", source_ip="10.10.0.11")])[0]
    hi = ce.group([_alert(ctx, "a2", "NX-A-005", "A", 0, sev="critical", user_id="x")])[0]
    assert not low["incident_candidate"] and hi["incident_candidate"]

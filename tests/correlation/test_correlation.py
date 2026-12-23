from backend.correlation.engine import CorrelationConfig, CorrelationEngine
from tests.correlation.test_engine_and_correlation import _alert


def test_correlation_episode_cannot_chain_beyond_window(ctx):
    ce = CorrelationEngine(ctx, CorrelationConfig(window=600))
    alerts = [_alert(ctx, f"a{i}", "NX-A-001", "A", t, user_id="alice.ng")
              for i, t in enumerate([0, 500, 1000])]
    groups = ce.group(alerts)
    assert len(groups) == 2
    assert all(g["_last_ts"] - g["_first_ts"] <= 600 for g in groups)


def test_multi_identity_alert_does_not_bridge_independent_users(ctx):
    ce = CorrelationEngine(ctx)
    a = _alert(ctx, "a1", "NX-A-001", "A", 0, user_id="alice.ng")
    b = _alert(ctx, "a2", "NX-A-002", "A", 1, source_ip="203.0.113.9")
    b["entities"]["user_id"] = ["alice.ng", "bruno.silva"]
    c = _alert(ctx, "a3", "NX-A-005", "A", 2, user_id="bruno.silva")
    assert len(ce.group([a, b, c])) == 3


def test_shared_evidence_links_events_across_categories(ctx):
    ce = CorrelationEngine(ctx)
    a = _alert(ctx, "a1", "NX-A-001", "A", 0, user_id="alice.ng")
    b = _alert(ctx, "a2", "NX-J-091", "J", 20, hostname="workstation")
    b["source_event_ids"] = a["source_event_ids"]
    assert len(ce.group([a, b])) == 1

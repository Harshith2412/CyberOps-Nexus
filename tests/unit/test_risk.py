import copy

import pytest

from backend.risk.engine import PolicyError, RiskEngine, load_policy


def A(**kw):
    base = {"alert_id": "a", "rule_id": "NX-A-001", "severity": "medium", "confidence": 0.6, "entities": {}}
    base.update(kw)
    return base


def test_score_bounds_and_explanation(ctx):
    r = RiskEngine(ctx).score("k", [A()], 0)
    assert 0 <= r["score"] <= 100 and len(r["components"]) == 9
    assert abs(sum(c["contribution"] for c in r["components"]) - r["score"]) < 0.05


def test_missing_data_uses_neutral_value_and_is_reported(ctx):
    r = RiskEngine(ctx).score("k", [A()], 0)
    assert "asset_criticality" in r["missing_inputs"]
    assert [c for c in r["components"] if c["component"] == "asset_criticality"][0]["value"] == 0.5


def test_critical_asset_and_privileged_identity_raise_score(ctx):
    eng = RiskEngine(ctx)
    lo = eng.score("a", [A(entities={"asset_id": [ctx.resolve_asset_id("WS-ENG-01")], "user_id": ["alice.ng"]})], 0)["score"]
    hi = eng.score("b", [A(entities={"asset_id": [ctx.resolve_asset_id("DC-01")], "user_id": ["adm.kofi"]})], 0)["score"]
    assert hi > lo


def test_duplicates_do_not_increase_correlation_strength(ctx):
    eng = RiskEngine(ctx)
    one = eng.score("a", [A()], 0)["score"]
    dup = eng.score("b", [A(alert_id=f"x{i}") for i in range(6)], 0)["score"]
    assert one == dup


def test_distinct_rules_increase_correlation_strength(ctx):
    eng = RiskEngine(ctx)
    assert eng.score("b", [A(rule_id=f"NX-A-00{i}") for i in range(1, 4)], 0)["score"] > eng.score("a", [A()], 0)["score"]


def test_active_ti_raises_and_expired_does_not(ctx):
    eng = RiskEngine(ctx)
    from backend.detection.testing import BASE_TS
    good = eng.score("a", [A(entities={"destination_ip": ["198.51.100.66"]})], BASE_TS)
    exp = eng.score("b", [A(entities={"destination_ip": ["198.51.100.88"]})], BASE_TS)
    assert good["score"] > exp["score"]


def test_vulnerability_component_from_open_findings(ctx):
    r = RiskEngine(ctx).score("v", [A(entities={"asset_id": [ctx.resolve_asset_id("srv-app-01")]})], 0)
    assert [c for c in r["components"] if c["component"] == "vulnerability_exposure"][0]["value"] == pytest.approx(0.98)


def test_history_recorded_on_change(ctx):
    eng = RiskEngine(ctx)
    eng.score("k", [A()], 0)
    eng.score("k", [A()], 1)
    eng.score("k", [A(severity="critical")], 2)
    assert len(eng.history["k"]) == 2


def test_policy_update_requires_admin(ctx):
    eng = RiskEngine(ctx)
    with pytest.raises(PermissionError):
        eng.update_policy(load_policy(), "ana", {"analyst"})


def test_policy_versioning(ctx):
    eng = RiskEngine(ctx)
    p = copy.deepcopy(eng.policy)
    p["weights"]["business_impact"] = 0.2
    new = eng.update_policy(p, "admin.kim", {"admin"})
    assert new["version"] == 2 and len(eng.policy_history) == 2
    assert eng.score("z", [A()], 0)["policy_version"] == 2


@pytest.mark.parametrize("mut", [lambda p: p["weights"].pop("business_impact"),
                                 lambda p: p["weights"].__setitem__("business_impact", -1),
                                 lambda p: p["thresholds"].__setitem__("high", 10)])
def test_invalid_policies_rejected(ctx, mut):
    eng = RiskEngine(ctx)
    p = copy.deepcopy(eng.policy)
    mut(p)
    with pytest.raises(PolicyError):
        eng.update_policy(p, "admin.kim", {"admin"})


def test_band_thresholds(ctx):
    eng = RiskEngine(ctx)
    assert eng.band(10) == "low" and eng.band(45) == "medium" and eng.band(65) == "high" and eng.band(95) == "critical"

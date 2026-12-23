"""Parameterized positive/negative validation of every detection rule.
Counting note: pytest reports 2 test cases per rule (positive + negative)."""
from pathlib import Path

import pytest

from backend.common.util import ROOT
from backend.detection.engine import RuleError, load_rules, rule_from_dict
from backend.detection.testing import run_rule_case

RULES = load_rules(Path(ROOT / "detections" / "rules"))


@pytest.mark.parametrize("rule", RULES, ids=[r.id for r in RULES])
@pytest.mark.parametrize("case", ["positive", "negative"])
def test_rule_case(rule, case, ctx):
    res = run_rule_case(rule, ctx, case)
    assert res["passed"], res


def test_at_least_100_distinct_rules():
    assert len({r.id for r in RULES}) >= 100
    assert len({r.name for r in RULES}) == len(RULES)


def test_every_rule_has_required_metadata():
    for r in RULES:
        for k in ("description", "telemetry", "playbook", "false_positives", "investigation", "limitations", "expected"):
            assert r.meta.get(k), (r.id, k)
        assert r.meta["tests"]["positive"] and r.meta["tests"]["negative"]


def test_invalid_rule_rejected():
    with pytest.raises(RuleError):
        rule_from_dict({"id": "X", "name": "x", "description": "d", "kind": "single", "severity": "high",
                        "confidence": 0.5, "telemetry": [], "playbook": "IR-01", "false_positives": "",
                        "investigation": "", "limitations": "", "tests": {},
                        "where": [["a", "bogus_op", 1]]}, "A")

import pytest

from backend.incidents.service import ConcurrencyError, IncidentError, IncidentService
from backend.storage.db import Database

GROUP = {"group_id": "grp-1", "severity": "high", "alert_ids": ["a1"], "rules": ["NX-A-005"],
         "entities": {"user_id": ["alice.ng"], "asset_id": []}, "confidence": 0.8, "first_time": "t", "reasons": []}


@pytest.fixture
def svc(tmpdir_path):
    events = []
    s = IncidentService(Database(tmpdir_path / "db.sqlite"), clock=lambda: 1000.0, emit_event=events.append)
    s.events = events
    return s


def adv(s, iid, *states, roles={"admin"}):
    for st in states:
        s.transition(iid, st, "admin.kim", roles)


def test_create_is_idempotent(svc):
    a = svc.create_from_group(GROUP, None)
    b = svc.create_from_group(GROUP, None)
    assert a["incident_id"] == b["incident_id"] and len(svc.list()) == 1


def test_valid_full_lifecycle(svc):
    iid = svc.create_from_group(GROUP, None)["incident_id"]
    adv(svc, iid, "triage", "investigation", "incident_declared", "containment_requested", "approval",
        "containment_executed", "remediation", "recovery", "independent_verification")
    svc.attach_evidence(iid, "x", "EVD-1")
    svc.record_verification(iid, "x", True, {})
    svc.transition(iid, "closure", "admin.kim", {"admin"}, disposition="true_positive", note="done")
    svc.transition(iid, "post_incident_review", "admin.kim", {"admin"})
    assert svc.get(iid)["state"] == "post_incident_review"


@pytest.mark.parametrize("to", ["closure", "containment_executed", "recovery", "bogus"])
def test_illegal_transitions_rejected(svc, to):
    iid = svc.create_from_group(GROUP, None)["incident_id"]
    with pytest.raises(IncidentError):
        svc.transition(iid, to, "admin.kim", {"admin"})


def test_role_restrictions(svc):
    iid = svc.create_from_group(GROUP, None)["incident_id"]
    adv(svc, iid, "triage", "investigation")
    with pytest.raises(PermissionError):
        svc.transition(iid, "incident_declared", "ana", {"analyst"})


def test_closure_without_evidence_rejected_and_emits_event(svc):
    iid = svc.create_from_group(GROUP, None)["incident_id"]
    adv(svc, iid, "triage")
    with pytest.raises(IncidentError):
        svc.transition(iid, "closure", "x", {"investigator"}, disposition="false_positive", note="benign")
    assert svc.events[-1]["event_type"] == "incident_closure_rejected"


def test_true_positive_closure_requires_verification(svc):
    iid = svc.create_from_group(GROUP, None)["incident_id"]
    adv(svc, iid, "triage", "investigation", "incident_declared", "remediation", "recovery", "independent_verification")
    svc.attach_evidence(iid, "x", "EVD-1")
    with pytest.raises(IncidentError):
        svc.transition(iid, "closure", "x", {"investigator"}, disposition="true_positive")


def test_false_positive_closure_with_evidence_and_note(svc):
    iid = svc.create_from_group(GROUP, None)["incident_id"]
    adv(svc, iid, "triage")
    svc.attach_evidence(iid, "x", "EVD-2")
    svc.transition(iid, "closure", "x", {"investigator"}, disposition="false_positive", note="travel confirmed")
    assert svc.get(iid)["disposition"] == "false_positive"


def test_escalated_closure_requires_admin(svc):
    iid = svc.create_from_group(GROUP, None)["incident_id"]
    adv(svc, iid, "triage", "investigation", "incident_declared", "escalated")
    with pytest.raises(IncidentError):
        svc.transition(iid, "closure", "x", {"investigator"}, disposition="escalated_closure", note="j")
    svc.transition(iid, "closure", "admin.kim", {"admin"}, disposition="escalated_closure", note="handed to IR firm")


def test_optimistic_concurrency(svc):
    iid = svc.create_from_group(GROUP, None)["incident_id"]
    doc = svc.get(iid)
    svc.add_note(iid, "a", "first")
    with pytest.raises(ConcurrencyError):
        svc._save(doc, doc["version"])


def test_timeline_records_actions(svc):
    iid = svc.create_from_group(GROUP, None)["incident_id"]
    svc.add_task(iid, "a", "collect logs", "inv.alex")
    svc.assign(iid, "a", "inv.alex")
    kinds = [t["kind"] for t in svc.timeline(iid)]
    assert kinds == ["created", "task", "assigned"]


def test_state_persists_across_restart(tmpdir_path):
    s1 = IncidentService(Database(tmpdir_path / "p.sqlite"))
    iid = s1.create_from_group(GROUP, None)["incident_id"]
    s1.transition(iid, "triage", "a", {"analyst"})
    s2 = IncidentService(Database(tmpdir_path / "p.sqlite"))
    assert s2.get(iid)["state"] == "triage"

import threading

import pytest

from backend.response.engine import OPERATIONS, ResponseEngine, ResponseError, SimulatedEnvironment
from backend.storage.db import Database

INV, APPR, OPER = {"investigator"}, {"approver"}, {"operator"}
J = {"type": "analyst", "evidence_ids": ["EVD-1"], "rationale": "confirmed"}


class Clock:
    def __init__(self):
        from backend.detection.testing import BASE_TS
        self.t = BASE_TS

    def __call__(self):
        return self.t


@pytest.fixture
def rig(ctx, inventory, tmpdir_path):
    clock, events = Clock(), []
    env = SimulatedEnvironment(inventory)
    env.accounts["alice.ng"]["sessions"] = ["sess-1"]
    eng = ResponseEngine(Database(tmpdir_path / "r.sqlite"), env, ctx, clock=clock, emit_event=events.append)
    return eng, env, clock, events


def req(eng, op="isolate_endpoint", target="WS-ENG-01", key="k1", who="inv.alex", roles=INV, just=J, params=None):
    return eng.request(operation=op, target=target, incident_id="INC-1", requester=who, roles=roles,
                       idempotency_key=key, justification=just, params=params)


def full(eng, **kw):
    j = req(eng, **kw)
    eng.approve(j["job_id"], "appr.sam", APPR)
    return eng.execute(j["job_id"], "op.jordan", OPER)


def test_dry_run_preview_contents(rig):
    j = req(rig[0])
    d = j["dry_run"]
    assert j["state"] == "pending_approval" and d["current_state"] == {"isolated": False}
    assert d["reversible"] and d["impact"] in ("low", "medium", "high", "critical") and d["requires_approval"]


def test_approved_containment_succeeds_and_is_verified(rig):
    j = full(rig[0])
    assert j["state"] == "succeeded" and j["verification"]["passed"] and rig[1].hosts["WS-ENG-01"]["isolated"]


@pytest.mark.parametrize("op,target,params,check", [
    ("suspend_account", "alice.ng", None, lambda e: not e.accounts["alice.ng"]["enabled"]),
    ("revoke_session", "alice.ng", {"session_id": "sess-1"}, lambda e: e.accounts["alice.ng"]["sessions"] == []),
    ("block_destination", "198.51.100.66", None, lambda e: "198.51.100.66" in e.blocked),
    ("deactivate_access_key", "AKIAEXAMPLEDORMANT01", None, lambda e: e.keys["AKIAEXAMPLEDORMANT01"] == "Inactive"),
    ("isolate_workload", "payments-api", None, lambda e: e.workloads["payments-api"]["isolated"]),
])
def test_each_operation_executes(rig, op, target, params, check):
    if op == "remediate_public_bucket":
        rig[1].buckets[target]["public"] = True
    j = full(rig[0], op=op, target=target, params=params, key=op)
    assert j["state"] == "succeeded" and check(rig[1])


def test_public_bucket_remediation(rig):
    rig[1].buckets["s3://nwm-hr-docs"]["public"] = True
    assert full(rig[0], op="remediate_public_bucket", target="s3://nwm-hr-docs")["state"] == "succeeded"


def test_remove_group_member(rig):
    rig[1].groups["Domain Admins"].add("chen.wei")
    j = full(rig[0], op="remove_group_member", target="chen.wei", params={"group": "Domain Admins"})
    assert j["state"] == "succeeded" and "chen.wei" not in rig[1].groups["Domain Admins"]


def test_no_op_when_already_in_state(rig):
    rig[1].hosts["WS-ENG-01"]["isolated"] = True
    assert req(rig[0])["state"] == "no_op"


def test_self_approval_rejected(rig):
    j = req(rig[0])
    with pytest.raises(PermissionError):
        rig[0].approve(j["job_id"], "inv.alex", {"approver"})


def test_non_approver_cannot_approve(rig):
    j = req(rig[0])
    with pytest.raises(PermissionError):
        rig[0].approve(j["job_id"], "x", INV)


def test_execute_without_approval_refused_and_audited(rig):
    j = req(rig[0])
    with pytest.raises(PermissionError):
        rig[0].execute(j["job_id"], "op.jordan", OPER)
    assert rig[3][-1]["event_type"] == "response_unapproved_attempt"
    assert not rig[1].hosts["WS-ENG-01"]["isolated"]


def test_rejected_request_cannot_execute(rig):
    j = req(rig[0])
    rig[0].approve(j["job_id"], "appr.sam", APPR, decision="reject")
    with pytest.raises(PermissionError):
        rig[0].execute(j["job_id"], "op.jordan", OPER)


def test_expired_approval_refused(rig):
    j = req(rig[0])
    rig[0].approve(j["job_id"], "appr.sam", APPR)
    rig[2].t += rig[0].approval_ttl + 1
    with pytest.raises(PermissionError):
        rig[0].execute(j["job_id"], "op.jordan", OPER)
    assert rig[0].get(j["job_id"])["state"] == "expired"


def test_stale_request_cannot_be_approved(rig):
    j = req(rig[0])
    rig[2].t += rig[0].request_ttl + 1
    with pytest.raises(ResponseError):
        rig[0].approve(j["job_id"], "appr.sam", APPR)


def test_idempotent_request_and_execution(rig):
    a, b = req(rig[0]), req(rig[0])
    assert a["job_id"] == b["job_id"]
    rig[0].approve(a["job_id"], "appr.sam", APPR)
    j1 = rig[0].execute(a["job_id"], "op.jordan", OPER)
    j2 = rig[0].execute(a["job_id"], "op.jordan", OPER)
    assert j1["attempts"] == j2["attempts"] == 1


def test_transient_failure_retried_with_bounded_attempts(rig):
    rig[1].transient_failures[("isolate_endpoint", "WS-ENG-01")] = 2
    j = full(rig[0])
    assert j["state"] == "succeeded" and j["attempts"] == 3


def test_exhausted_retries_roll_back(rig):
    rig[1].transient_failures[("isolate_endpoint", "WS-ENG-01")] = 10
    j = full(rig[0])
    assert j["state"] == "rolled_back" and j["attempts"] == rig[0].max_retries + 1


def test_timeout_not_retried_and_recovered(rig):
    rig[1].timeouts.add(("isolate_endpoint", "WS-ENG-01"))
    j = full(rig[0])
    assert j["attempts"] == 1 and j["state"] == "rolled_back"


def test_failed_postcondition_triggers_rollback(rig):
    rig[1].tamper_after_apply.add(("suspend_account", "alice.ng"))
    j = full(rig[0], op="suspend_account", target="alice.ng")
    assert j["state"] == "rolled_back" and j["rollback"]["consistent"]


def test_rollback_failure_escalates(rig):
    rig[1].tamper_after_apply.add(("isolate_endpoint", "WS-ENG-01"))
    rig[1].rollback_failures.add(("isolate_endpoint", "WS-ENG-01"))
    j = full(rig[0])
    assert j["state"] == "escalated" and j["escalation"]


def test_irreversible_operation_escalates_instead_of_rollback(rig):
    rig[1].buckets["s3://nwm-hr-docs"]["public"] = True
    rig[1].tamper_after_apply.add(("remediate_public_bucket", "s3://nwm-hr-docs"))
    j = full(rig[0], op="remediate_public_bucket", target="s3://nwm-hr-docs")
    assert j["state"] == "escalated" and "re-expose" in j["escalation"]["reason"]


def test_out_of_scope_target_rejected(rig):
    with pytest.raises(ResponseError):
        req(rig[0], target="prod-db-real-01")


def test_unknown_operation_rejected(rig):
    with pytest.raises(ResponseError):
        req(rig[0], op="exec_command")


@pytest.mark.parametrize("params", [{"group": "a;rm -rf /"}, {"group": "$(whoami)"}, {"group": "x", "extra": "y"}, {}])
def test_parameter_validation(rig, params):
    with pytest.raises(ResponseError):
        req(rig[0], op="remove_group_member", target="alice.ng", params=params)


@pytest.mark.parametrize("value,ok", [("198.51.100.66", True), ("198.51.100.77", False), ("198.51.100.88", False)])
def test_indicator_justification_gate(rig, value, ok):
    just = {"type": "indicator", "indicator_value": value}
    if ok:
        assert req(rig[0], op="block_destination", target=value, just=just)["state"] == "pending_approval"
    else:
        with pytest.raises(ResponseError):
            req(rig[0], op="block_destination", target=value, just=just)


def test_analyst_justification_requires_evidence(rig):
    with pytest.raises(ResponseError):
        req(rig[0], just={"type": "analyst", "rationale": "trust me"})


def test_concurrent_jobs_on_same_target_blocked(rig):
    eng = rig[0]
    a = req(eng, key="a")
    eng.approve(a["job_id"], "appr.sam", APPR)
    lock = eng._locks.setdefault("WS-ENG-01", threading.Lock())
    lock.acquire()
    try:
        with pytest.raises(ResponseError):
            eng.execute(a["job_id"], "op.jordan", OPER)
    finally:
        lock.release()
    assert eng.execute(a["job_id"], "op.jordan", OPER)["state"] == "succeeded"


def test_release_inverse_restores_service(rig):
    j = full(rig[0])
    r = rig[0].release_inverse(j["job_id"], "inv.alex", INV, "rel-1")
    rig[0].approve(r["job_id"], "appr.sam", APPR)
    assert rig[0].execute(r["job_id"], "op.jordan", OPER)["state"] == "succeeded"
    assert rig[1].hosts["WS-ENG-01"]["isolated"] is False


def test_every_operation_has_postcondition():
    assert len(OPERATIONS) >= 11 and all(o.rollback_policy in ("rollback", "escalate") for o in OPERATIONS.values())

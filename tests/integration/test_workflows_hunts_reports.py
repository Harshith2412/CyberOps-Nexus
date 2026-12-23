import tempfile
from pathlib import Path

import pytest

from backend.api.app import bootstrap_platform
from backend.hunting.engine import HuntError, load_hunts, to_opensearch
from backend.reporting.reports import incident_report_markdown
from backend.response.workflows import WORKFLOWS, WorkflowError, run_workflow

SYS = {"system"}


@pytest.fixture(scope="module")
def p():
    return bootstrap_platform(Path(tempfile.mkdtemp(prefix="nexus-wf-")))


def inc_for(p, rule):
    return next(i for i in p.incidents.list(limit=1000) if rule in i["rules"])


def test_soar01_enrichment_records_sources(p):
    aid = next(a for a, x in p.engine.alerts.items() if x["rule_id"] == "NX-C-028")
    r = run_workflow(p, "SOAR-01", "inv", {"investigator"}, alert_id=aid)
    assert r["intel"] and r["sources"] and r["risk"]["score"] > 0


def test_soar02_ti_lookup_gate(p):
    assert run_workflow(p, "SOAR-02", "x", SYS, value="198.51.100.66")["may_authorize_containment"]
    assert not run_workflow(p, "SOAR-02", "x", SYS, value="198.51.100.77")["may_authorize_containment"]


def test_soar03_04_asset_and_vulns(p):
    assert run_workflow(p, "SOAR-03", "x", SYS, asset="DC-01")["criticality"] == "critical"
    assert run_workflow(p, "SOAR-04", "x", SYS, asset="srv-web-01")["max_cvss"] >= 7.0
    with pytest.raises(WorkflowError):
        run_workflow(p, "SOAR-03", "x", SYS, asset="nope")


def test_soar05_is_idempotent(p):
    n = len(p.incidents.list(limit=1000))
    run_workflow(p, "SOAR-05", "x", SYS)
    assert len(p.incidents.list(limit=1000)) == n


def test_soar06_07_08(p):
    iid = inc_for(p, "NX-J-091")["incident_id"]
    r = run_workflow(p, "SOAR-06", "x", SYS, incident_id=iid)
    assert r["band"] in ("low", "medium", "high", "critical")
    run_workflow(p, "SOAR-07", "x", SYS, incident_id=iid, assignee="inv.alex")
    assert p.incidents.get(iid)["owner"] == "inv.alex" and len(p.incidents.get(iid)["tasks"]) == 3
    assert run_workflow(p, "SOAR-08", "x", SYS, incident_id=iid, recipient="inv.alex")["channel"] == "in_app"


def test_soar19_evidence_and_soar22_recommendations(p):
    iid = inc_for(p, "NX-J-091")["incident_id"]
    rec = run_workflow(p, "SOAR-19", "inv.alex", {"investigator"}, incident_id=iid)
    assert rec["sha256"] and rec["evidence_id"] in p.incidents.get(iid)["evidence_ids"]
    recs = run_workflow(p, "SOAR-22", "x", SYS, incident_id=iid)["recommendations"]
    assert recs and all(r["auto_apply"] is False and r["status"] == "proposed" for r in recs)
    assert all(r.get("evidence_alerts") or r.get("evidence_assets") or r.get("evidence_jobs") for r in recs)


def test_high_impact_workflow_only_creates_request(p):
    iid = inc_for(p, "NX-C-028")["incident_id"]
    job = run_workflow(p, "SOAR-14", "inv.alex", {"investigator"}, incident_id=iid, target="198.51.100.66",
                       idempotency_key="wf-block", justification={"type": "indicator", "indicator_value": "198.51.100.66"})
    assert job["state"] == "pending_approval" and "198.51.100.66" not in p.env.blocked


def test_soar20_and_21_on_failed_response(p):
    iid = inc_for(p, "NX-D-035")["incident_id"]
    p.env.tamper_after_apply.add(("deactivate_access_key", "AKIAEXAMPLEDORMANT01"))
    job = run_workflow(p, "SOAR-16", "inv.alex", {"investigator"}, incident_id=iid, target="AKIAEXAMPLEDORMANT01",
                       idempotency_key="wf-key", justification={"type": "analyst", "evidence_ids": ["e"], "rationale": "r"})
    p.response.approve(job["job_id"], "appr.sam", {"approver"})
    assert p.response.execute(job["job_id"], "op.jordan", {"operator"})["state"] == "rolled_back"
    for st, roles in (("triage", {"analyst"}), ("investigation", {"investigator"}), ("incident_declared", {"investigator"})):
        p.incidents.transition(iid, st, "x", roles)
    assert run_workflow(p, "SOAR-21", "x", SYS, incident_id=iid)["action"] == "escalated"
    assert p.incidents.get(iid)["state"] == "escalated"
    assert run_workflow(p, "SOAR-20", "x", SYS, incident_id=iid)["passed"] is False


def test_workflow_role_and_unknown_checks(p):
    with pytest.raises(PermissionError):
        run_workflow(p, "SOAR-02", "aud", {"auditor"}, value="x")
    with pytest.raises(WorkflowError):
        run_workflow(p, "SOAR-99", "x", SYS)


def test_failed_workflow_is_recorded(p):
    with pytest.raises(KeyError):
        run_workflow(p, "SOAR-06", "x", SYS, incident_id="INC-NOPE")
    assert p.workflow_runs[-1]["status"] == "failed"


def test_all_22_workflows_registered():
    assert sorted(WORKFLOWS) == [f"SOAR-{i:02d}" for i in range(1, 23)]


def test_incident_report_contains_sections(p):
    iid = inc_for(p, "NX-J-091")["incident_id"]
    md = incident_report_markdown(p, iid)
    for s in ("Executive summary", "Risk assessment", "Detections", "Response actions", "Evidence", "Timeline"):
        assert f"## {s}" in md


@pytest.mark.parametrize("hid", ["HUNT-ID-03", "HUNT-EP-04", "HUNT-NET-01", "HUNT-CL-04", "HUNT-APP-03", "HUNT-MS-03"])
def test_opensearch_translation(p, hid):
    h = next(x for x in p.hunts if x["id"] == hid)
    q = to_opensearch(h, p.ctx)
    assert q["body"]["query"]["bool"] and q["verification_class"] == "NOT_RUN"
    assert q["fully_translatable"] == (not q["post_filter_in_nexus"])


def test_translation_operator_coverage(p):
    h = {"id": "H", "where": [["a", "eq", 1], ["b", "ne", 2], ["c", "in", [1]], ["d", "nin", [2]], ["e", "gte", 3],
                              ["f", "contains", "x"], ["g", "startswith", "y"], ["h", "regex", "z.*"], ["i", "exists"],
                              ["j", "missing"], ["user_id", "in_ref", "approved_admins"], ["k", "not_approved", "approved_changes"],
                              ["file_path", "startswith_ref", "protected_documents"], ["user_id", "outside_hours", "user_hours"]],
         "group_by": ["a", "b"], "having_min": 2}
    q = to_opensearch(h, p.ctx)
    assert len(q["body"]["query"]["bool"]["filter"]) == 9 and len(q["body"]["query"]["bool"]["must_not"]) == 4
    assert q["post_filter_in_nexus"] == [["user_id", "outside_hours", "user_hours"]] and "multi_terms" in q["body"]["aggs"]["by_key"]


def test_hunt_loader_rejects_bad_hunt(tmpdir_path):
    (tmpdir_path / "bad.yaml").write_text("hunts:\n- {id: X, where: [[a, nope, 1]]}\n")
    with pytest.raises(HuntError):
        load_hunts(tmpdir_path)

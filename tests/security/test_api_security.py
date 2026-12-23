"""Negative security tests: unauthorized users cannot modify rules, read restricted investigations, alter
evidence, self-approve, run arbitrary commands, suppress alerts, modify incident/audit records, or act on
out-of-scope assets. Also checks authentication, fail-closed live profile, rate limiting and headers."""
import base64

import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app


@pytest.fixture(scope="module")
def client(sim_platform):
    return TestClient(create_app(sim_platform))


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


@pytest.fixture(scope="module")
def incident_id(client):
    return client.get("/api/v1/incidents?limit=1", headers=H("sim-admin")).json()["items"][0]["incident_id"]


def test_missing_token_401(client):
    r = client.get("/api/v1/alerts")
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated" and r.json()["error"]["correlation_id"]


def test_invalid_token_401(client):
    assert client.get("/api/v1/alerts", headers=H("forged")).status_code == 401


def test_live_profile_fails_closed(sim_platform):
    c = TestClient(create_app(sim_platform, profile="local_core"))
    r = c.get("/api/v1/alerts", headers=H("sim-admin"))
    assert r.status_code == 503 and r.json()["error"]["code"] == "auth_unavailable"


@pytest.mark.parametrize("tok", ["sim-analyst", "sim-investigator", "sim-operator", "sim-approver", "sim-auditor"])
def test_non_admin_cannot_modify_detection_rules(client, tok):
    assert client.post("/api/v1/detections/NX-A-001/status", headers=H(tok), json={"status": "deprecated"}).status_code == 403


@pytest.mark.parametrize("tok", ["sim-analyst", "sim-operator", "sim-approver"])
def test_restricted_investigations_and_evidence(client, tok):
    assert client.get("/api/v1/investigations", headers=H(tok)).status_code == 403
    assert client.get("/api/v1/evidence", headers=H(tok)).status_code == 403


def test_no_api_to_alter_evidence_or_audit(client):
    paths = {(r.path, m) for r in client.app.routes for m in getattr(r, "methods", [])}
    assert not any(p.startswith("/api/v1/evidence/{") and m in ("PUT", "PATCH", "DELETE") for p, m in paths)
    assert not any(p.startswith("/api/v1/audit") and m != "GET" for p, m in paths)


def test_audit_requires_auditor_or_admin(client):
    assert client.get("/api/v1/audit", headers=H("sim-analyst")).status_code == 403
    assert client.get("/api/v1/audit", headers=H("sim-auditor")).status_code == 200


def test_analyst_cannot_suppress_alerts(client):
    r = client.post("/api/v1/detections/suppressions", headers=H("sim-investigator"),
                    json={"rule_id": "NX-A-008", "field": "user_id", "value": "x", "reason": "noise"})
    assert r.status_code == 403


def test_self_approval_blocked_via_api(client, incident_id):
    j = client.post("/api/v1/approvals", headers=H("sim-investigator"), json={
        "incident_id": incident_id, "operation": "isolate_endpoint", "target": "WS-HUM-06", "idempotency_key": "api-self",
        "justification": {"type": "analyst", "evidence_ids": ["e"], "rationale": "r"}}).json()
    assert client.post(f"/api/v1/approvals/{j['job_id']}/approve", headers=H("sim-investigator")).status_code == 403
    assert client.post(f"/api/v1/approvals/{j['job_id']}/execute", headers=H("sim-operator")).status_code == 403


def test_full_approval_flow_via_api(client, incident_id):
    j = client.post("/api/v1/approvals", headers=H("sim-investigator"), json={
        "incident_id": incident_id, "operation": "isolate_endpoint", "target": "WS-CUS-07", "idempotency_key": "api-ok",
        "justification": {"type": "analyst", "evidence_ids": ["e"], "rationale": "r"}}).json()
    assert client.post(f"/api/v1/approvals/{j['job_id']}/approve", headers=H("sim-approver")).status_code == 200
    r = client.post(f"/api/v1/approvals/{j['job_id']}/execute", headers=H("sim-operator"))
    assert r.status_code == 200 and r.json()["state"] == "succeeded"


@pytest.mark.parametrize("body", [
    {"operation": "run_shell", "target": "WS-ENG-01"},
    {"operation": "isolate_endpoint", "target": "WS-ENG-01; rm -rf /"},
    {"operation": "remove_group_member", "target": "alice.ng", "params": {"group": "x`id`"}},
    {"operation": "isolate_endpoint", "target": "real-prod-server"}])
def test_arbitrary_commands_and_out_of_scope_rejected(client, incident_id, body):
    body = {"incident_id": incident_id, "idempotency_key": f"neg-{abs(hash(str(body)))}",
            "justification": {"type": "analyst", "evidence_ids": ["e"], "rationale": "r"}, **body}
    assert client.post("/api/v1/approvals", headers=H("sim-investigator"), json=body).status_code == 400


def test_analyst_cannot_request_response(client, incident_id):
    r = client.post("/api/v1/approvals", headers=H("sim-analyst"), json={"incident_id": incident_id})
    assert r.status_code == 403


def test_approval_required_workflow_cannot_bypass_via_workflow_endpoint(client):
    assert client.post("/api/v1/workflows/SOAR-09/run", headers=H("sim-investigator"), json={}).status_code == 400


def test_auditor_cannot_modify_incident(client, incident_id):
    assert client.post(f"/api/v1/incidents/{incident_id}/notes", headers=H("sim-auditor"), json={"text": "x"}).status_code == 403
    assert client.post(f"/api/v1/incidents/{incident_id}/transition", headers=H("sim-auditor"),
                       json={"to": "triage"}).status_code == 403


def test_illegal_incident_transition_400(client, incident_id):
    r = client.post(f"/api/v1/incidents/{incident_id}/transition", headers=H("sim-admin"), json={"to": "closure"})
    assert r.status_code == 400


def test_only_admin_changes_risk_policy(client):
    pol = client.get("/api/v1/risk/policy", headers=H("sim-analyst")).json()["active"]
    assert client.put("/api/v1/risk/policy", headers=H("sim-investigator"), json=pol).status_code == 403


def test_evidence_upload_validation(client, incident_id):
    bad = client.post("/api/v1/evidence", headers=H("sim-investigator"),
                      json={"incident_id": incident_id, "evidence_type": "log_extract", "content_b64": "%%%"})
    assert bad.status_code == 400
    bad2 = client.post("/api/v1/evidence", headers=H("sim-investigator"), json={
        "incident_id": incident_id, "evidence_type": "../../x", "content_b64": base64.b64encode(b"x").decode()})
    assert bad2.status_code == 400


def test_evidence_upload_and_verify(client, incident_id):
    r = client.post("/api/v1/evidence", headers=H("sim-investigator"), json={
        "incident_id": incident_id, "evidence_type": "log_extract", "content_b64": base64.b64encode(b"hello").decode()})
    assert r.status_code == 200
    v = client.post(f"/api/v1/evidence/{r.json()['evidence_id']}/verify", headers=H("sim-auditor")).json()
    assert v["valid"]


@pytest.mark.parametrize("path", ["/api/v1/investigations/..%2F..%2Fetc%2Fpasswd", "/api/v1/investigations/DFIR-01x",
                                  "/api/v1/playbooks/..%2Fsecret"])
def test_path_traversal_rejected(client, path):
    assert client.get(path, headers=H("sim-admin")).status_code == 404


def test_rate_limit(sim_platform):
    c = TestClient(create_app(sim_platform, rate_per_minute=3))
    codes = [c.get("/api/v1/workflows", headers=H("sim-analyst")).status_code for _ in range(5)]
    assert codes[:3] == [200] * 3 and codes[3] == 429


def test_security_headers_and_correlation_id(client):
    r = client.get("/api/v1/metrics", headers={**H("sim-analyst"), "X-Correlation-ID": "abc-123"})
    assert r.headers["X-Correlation-ID"] == "abc-123" and r.headers["X-Content-Type-Options"] == "nosniff"
    r2 = client.get("/api/v1/metrics", headers={**H("sim-analyst"), "X-Correlation-ID": "<script>"})
    assert r2.headers["X-Correlation-ID"] != "<script>"


def test_pagination_bounds(client):
    r = client.get("/api/v1/alerts?limit=100000&offset=-5", headers=H("sim-analyst")).json()
    assert r["limit"] == 500 and r["offset"] == 0


def test_denied_requests_are_audited(client):
    client.get("/api/v1/audit", headers=H("sim-analyst"))
    rows = client.get("/api/v1/audit", headers=H("sim-auditor")).json()["items"]
    assert any(r["outcome"].startswith("denied") for r in rows)


def test_ingest_requires_ingest_role(client):
    assert client.post("/api/v1/events", headers=H("sim-analyst"), json={"envelopes": []}).status_code == 403

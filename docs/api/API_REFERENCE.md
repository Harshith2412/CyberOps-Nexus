# API reference

69 operations under `/api/v1` (health endpoints excluded). Full schema: docs/api/openapi.json. Authentication: `Authorization: Bearer <token>`; simulation tokens are listed in backend/auth/rbac.py and are rejected outside the simulation profile.

Errors: `{"error": {"code", "message", "correlation_id"}}`. Pagination: `limit` (max 500) / `offset`. Every response carries `X-Correlation-ID`.

| Method | Path |
|---|---|
| GET | `/api/v1/alerts` |
| GET | `/api/v1/alerts/{alert_id}` |
| POST | `/api/v1/alerts/{alert_id}/assign` |
| POST | `/api/v1/alerts/{alert_id}/enrich` |
| GET | `/api/v1/alerts/{alert_id}/risk` |
| POST | `/api/v1/alerts/{alert_id}/status` |
| GET | `/api/v1/approvals` |
| POST | `/api/v1/approvals` |
| GET | `/api/v1/approvals/{job_id}` |
| POST | `/api/v1/approvals/{job_id}/approve` |
| POST | `/api/v1/approvals/{job_id}/execute` |
| POST | `/api/v1/approvals/{job_id}/reject` |
| GET | `/api/v1/assets` |
| GET | `/api/v1/assets/{asset_id}` |
| PATCH | `/api/v1/assets/{asset_id}/criticality` |
| GET | `/api/v1/audit` |
| GET | `/api/v1/correlations` |
| POST | `/api/v1/correlations/run` |
| GET | `/api/v1/correlations/{group_id}` |
| GET | `/api/v1/detections` |
| POST | `/api/v1/detections/suppressions` |
| GET | `/api/v1/detections/suppressions/list` |
| GET | `/api/v1/detections/{rule_id}` |
| POST | `/api/v1/detections/{rule_id}/status` |
| POST | `/api/v1/detections/{rule_id}/test` |
| GET | `/api/v1/events` |
| POST | `/api/v1/events` |
| GET | `/api/v1/events/{event_id}` |
| GET | `/api/v1/evidence` |
| POST | `/api/v1/evidence` |
| POST | `/api/v1/evidence/export` |
| GET | `/api/v1/evidence/{evidence_id}` |
| GET | `/api/v1/evidence/{evidence_id}/custody` |
| POST | `/api/v1/evidence/{evidence_id}/verify` |
| GET | `/api/v1/hunts` |
| GET | `/api/v1/hunts/{hunt_id}` |
| POST | `/api/v1/hunts/{hunt_id}/run` |
| GET | `/api/v1/identities` |
| GET | `/api/v1/identities/{user_id}` |
| GET | `/api/v1/incidents` |
| POST | `/api/v1/incidents` |
| GET | `/api/v1/incidents/{incident_id}` |
| POST | `/api/v1/incidents/{incident_id}/assign` |
| POST | `/api/v1/incidents/{incident_id}/notes` |
| POST | `/api/v1/incidents/{incident_id}/tasks` |
| GET | `/api/v1/incidents/{incident_id}/timeline` |
| POST | `/api/v1/incidents/{incident_id}/transition` |
| GET | `/api/v1/indicators` |
| POST | `/api/v1/indicators` |
| GET | `/api/v1/indicators/lookup` |
| POST | `/api/v1/indicators/{key}/revoke` |
| GET | `/api/v1/integrations` |
| GET | `/api/v1/investigations` |
| GET | `/api/v1/investigations/{inv_id}` |
| GET | `/api/v1/metrics` |
| GET | `/api/v1/metrics/prometheus` |
| GET | `/api/v1/playbooks` |
| GET | `/api/v1/playbooks/{pb_id}` |
| GET | `/api/v1/reports/evaluation` |
| GET | `/api/v1/reports/incidents/{incident_id}` |
| GET | `/api/v1/risk/policy` |
| PUT | `/api/v1/risk/policy` |
| GET | `/api/v1/vulnerabilities` |
| POST | `/api/v1/vulnerabilities/import` |
| POST | `/api/v1/vulnerabilities/{finding_id}/close` |
| POST | `/api/v1/vulnerabilities/{finding_id}/exception` |
| GET | `/api/v1/workflows` |
| GET | `/api/v1/workflows/runs` |
| POST | `/api/v1/workflows/{wid}/run` |

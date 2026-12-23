# Requirements traceability matrix

| ID | Requirement | Implementation | Test | Evidence | Class | Result | Limitation |
|---|---|---|---|---|---|---|---|
| REQ-01 | Environment inspection and limitations | evidence/runs/*/environment.json | - | environment.json | LIVE_LOCAL | done | no container runtime/Go/Rust/PowerShell |
| REQ-02 | BUILD_STATE maintained | BUILD_STATE.md | - | BUILD_STATE.md | LIVE_LOCAL | done | - |
| REQ-03 | Deterministic simulation (seeded, labels separate) | lab/simulator/ | tests/e2e/test_e2e.py::test_dataset_is_deterministic | evaluation/datasets/*/labels.json | SIMULATED | pass | synthetic data |
| REQ-04 | Enterprise lab inventory targets | lab/simulator/inventory.py | tests/unit | lab/assets/inventory.json | SIMULATED | pass | all assets modeled, none deployed |
| REQ-05 | Telemetry ingestion with validation/dedup/DLQ/redaction/rate limit/retry | backend/ingestion/ | tests/unit/test_ingestion.py | detection_results.json | CONTRACT_TESTED | pass | no live collectors |
| REQ-06 | Versioned normalized schema | backend/normalization/schema.py | tests/unit/test_ingestion.py | - | LIVE_LOCAL | pass | OCSF/ECS-inspired, not compliant |
| REQ-07 | >=100 executable rules with +/- tests (101 rules) | detections/rules/ | tests/detection/test_rules.py | evaluation/results/rule_tests.json | LIVE_LOCAL | 202/202 pass | - |
| REQ-08 | Rule lifecycle | backend/detection/engine.py | tests/correlation/test_engine_and_correlation.py::test_lifecycle_transitions_enforced | - | LIVE_LOCAL | pass | - |
| REQ-09 | Sigma/YARA compatibility | scripts/export_sigma.py, detections/yara/ | tests/e2e::test_sigma_export_validates_with_pysigma, tests/forensics::test_yara_live_classification | detections/sigma/EXPORT_REPORT.json | LIVE_LOCAL | pass | only single-event rules exportable to Sigma |
| REQ-10 | Stateful multi-source correlation | backend/correlation/, detections/rules/J_correlation.yaml | tests/correlation/ | correlation_results.json | SIMULATED | pass | grouping accuracy low on reused identities |
| REQ-11 | Explainable risk scoring, versioned policy, RBAC | backend/risk/, config/risk_policy_v1.json | tests/unit/test_risk.py | evaluation/results/*/risk_samples.json | LIVE_LOCAL | pass | weights not statistically validated |
| REQ-12 | Threat intel (MISP/STIX import, expiry, confidence gate) | backend/intelligence/ | tests/unit/test_intel_vulns.py | safety_checks.json | CONTRACT_TESTED | pass | no live MISP/OpenCTI |
| REQ-13 | >=30 hunts with OpenSearch translation | hunting/queries/hunts.yaml | tests/integration/test_workflows_hunts_reports.py | evaluation/results/hunts.json | SIMULATED | pass | OpenSearch NOT_RUN |
| REQ-14 | >=40 assessment scenarios (42) | lab/simulator/generate.py | tests/e2e | scenario_results.json | SIMULATED | dev 42/42, held-out 41/42 detected | no Atomic/Caldera execution |
| REQ-15 | Incident lifecycle with closure gates | backend/incidents/ | tests/unit/test_incidents.py | incident_results.json | LIVE_LOCAL | pass | SQLite not PostgreSQL |
| REQ-16 | 20 playbooks x 15 sections | playbooks/ | tests/e2e::test_playbooks_complete | - | LIVE_LOCAL | pass | - |
| REQ-17 | 22 SOAR workflows with approval safety | backend/response/ | tests/response/, tests/integration/ | response_workflow_results.json | SIMULATED | pass | simulated targets only |
| REQ-18 | Evidence management and chain of custody | backend/evidence/ | tests/forensics/ | forensic_investigation_results.json | LIVE_LOCAL | pass | not legally certified |
| REQ-19 | 10 forensic investigations | investigations/ | - | forensic_investigation_results.json | SIMULATED | 10 written | no memory/disk images |
| REQ-20 | Malware analysis (safe samples, YARA, sandbox report ingest) | backend/forensics/analysis.py | tests/forensics/ | - | CONTRACT_TESTED | pass | no detonation; CAPE/Ghidra BLOCKED |
| REQ-21 | Vulnerability import/correlation | backend/vulnerabilities/ | tests/unit/test_intel_vulns.py | - | CONTRACT_TESTED | pass | no scans executed |
| REQ-22 | SOC dashboard from real APIs | frontend/index.html | tests/e2e::test_api_dashboard_endpoints | - | LIVE_LOCAL | pass | vanilla JS, not React/TS; no screenshots (no browser) |
| REQ-23 | >=40 API operations (69) | backend/api/app.py | tests/security/, tests/e2e::test_api_operation_count | docs/api/openapi.json | LIVE_LOCAL | pass | - |
| REQ-24 | Platform security + negative tests | backend/auth/, backend/api/ | tests/security/test_api_security.py | reports/bandit_report.json | LIVE_LOCAL | pass | Keycloak BLOCKED; live profiles fail closed |
| REQ-26 | >=100 automated tests, coverage >=85% | tests/ | pytest | reports/test_results.xml, reports/coverage_report.json | LIVE_LOCAL | see RESULTS.md | - |
| REQ-27 | Evaluation with held-out data and metrics | evaluation/run_evaluation.py | - | evaluation_summary.json | SIMULATED | targets partly missed | see RESULTS.md |
| REQ-28 | ATT&CK coverage + Navigator layer | evaluation/run_evaluation.py | - | reports/attack_navigator_layer.json | SIMULATED | done | tested observations only |
| REQ-29 | Post-incident hardening recommendations | backend/response/workflows.py (SOAR-22) | tests/integration | incident_results.json | SIMULATED | pass | never auto-applied |
| REQ-30 | Observability, backup/restore | backend/api/app.py metrics, backend/storage/db.py | tests/e2e::test_backup_and_restore_preserves_records_and_evidence | - | LIVE_LOCAL | pass | Prometheus/Grafana BLOCKED |
| REQ-31 | CI/CD pipeline | .github/workflows/ci.yml | - | - | NOT_RUN | defined | GitHub Actions not executed here; ruff+bandit+pytest run locally |
| REQ-34 | Evidence runs and charts | evidence/runs/, reports/charts/ | - | evidence_manifest.sha256 | LIVE_LOCAL | done | - |
| REQ-37 | End-to-end demo with failure path | cli/nexus.py demo, SCN-38/SCN-42 | tests/e2e::test_demo_chain_correlation | response_workflow_results.json | SIMULATED | pass | - |
| REQ-LOCALSOC | Local SOC / Enterprise / Cloud / Extended DFIR profiles | compose.yaml, infrastructure/ | - | - | BLOCKED | not executed | no container runtime or cloud account |

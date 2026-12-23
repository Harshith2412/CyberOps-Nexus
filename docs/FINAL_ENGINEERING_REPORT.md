# Final engineering report — CyberOps Nexus

**Scope delivered:** Simulation profile, fully executed. All other profiles: implementation/configuration present
where noted, verification BLOCKED or NOT_RUN. Evidence run: `evidence/runs/20261222T225017Z/`.

## 1. Summary of outcomes vs acceptance criteria
| Outcome | Minimum | Delivered | Verification |
|---|---|---|---|
| Executable detection rules | 100 | 101 | 202/202 positive/negative cases pass |
| Assessment scenarios | 40 | 42 | dev 42/42 detected; held-out 41/42 |
| IR playbooks | 20 | 20 (15 sections each) | test_playbooks_complete |
| Hunting queries | 30 | 30 | all executed on dev event store |
| Forensic investigations | 10 | 10 | simulated cases; hashes re-verified |
| Response workflows | 20 | 22 | unit + integration + e2e |
| Automated tests | 100 | 452 (202 parameterized rule cases) | all pass, 0 skipped |
| API operations | 40 | 69 | OpenAPI generated |
| Evaluation events | 25,000 | 29,899 dev / 29,703 held-out accepted | — |
| Held-out scenarios | 30 | 42 (+50 hard-benign) | — |
| Core coverage | 85% target | 87.12% | coverage.py, no exclusions |
| Precision | 90% target | 68.3% sequence / 80.2% alert (held-out) | **not met** |
| Recall | 85% target | 97.6% sequence (held-out) | met |
| FPR | ≤5% target | 0.171% benign events; 38% hard-benign sequences | met / **not met** |

## 2. What works (verified)
- End-to-end pipeline on ~30k events/dataset with 16 native source formats, dedup, DLQ, redaction.
- Stateful detection with out-of-order tolerance, suppression, lifecycle, and self-monitoring rules (NX-I-085..088
  fired on platform audit events during safety checks).
- Correlation: all 3 expected multi-source detections fired on both datasets.
- Response safety: 16/16 safety checks per dataset (low-confidence/expired IOC rejection, scope, injection, role,
  self-approval, missing approval, expired approval, idempotency, closure without evidence, evidence tampering, and
  the three self-detection rules).
- Recovery: 3 incidents resolved with verified recovery per dataset; 1 intentional failure rolled back and escalated.
- Backup/restore: incident counts and evidence hashes verified after restore (`reports/backup_restore_result.json`).

## 3. What does not meet the brief
- Precision and hard-benign FPR targets (root causes and fixes in LIMITATIONS.md).
- Incident grouping accuracy (61.9% dev / 31.7% held-out) due to identity reuse across scenarios.
- No Go/Rust/PowerShell components, no React/TypeScript UI, no screenshots.
- External tools: none run live except YARA, pySigma and the core; no LIVE_CLOUD integrations.
- OIDC not implemented; PostgreSQL untested; CI pipeline defined but not executed.

## 4. Security review
ruff (incl. flake8-bandit) clean; bandit 0 findings after one annotated false positive; manual review of every API
route for authorization; negative tests for each prohibited action. Residual risks: THREAT_MODEL.md.

## 5. Documentation claims check
Data-driven docs (RESULTS, RULE_CATALOG, ATTACK_COVERAGE, HUNT_CATALOG, INTEGRATIONS, API_REFERENCE, traceability) are
generated from run artifacts by `scripts/gen_docs.py`. Narrative docs quote only values present in those artifacts.

## 6. Remaining work for live enterprise and cloud deployment
1. OIDC validation against Keycloak; TLS; secrets manager.
2. PostgreSQL migration and multi-process locking for response jobs.
3. Container profile bring-up with pinned, verified images; Kafka-based ingestion with consumer offsets and DLQ topic.
4. Real adapters (Wazuh active response / EDR isolation, IdP session revocation, AWS IAM/S3, Kubernetes NetworkPolicy)
   scoped to tagged lab resources, each promoted to LIVE_* only after observed verification.
5. Isolated Windows/Linux lab with Sysmon/Wazuh/osquery and reviewed Atomic Red Team tests.
6. Velociraptor/Volatility/TSK against authorized lab images.
7. Precision work (context feeds, adaptive baselines) re-measured on a fresh held-out set.

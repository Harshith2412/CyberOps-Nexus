# CyberOps Nexus

Unified detection, threat intelligence, security automation and incident response — an original security operations
platform built and evaluated in a **deterministic simulation** of a fictional enterprise (Northwind Meridian Corp).

> **Honesty notice.** All results come from synthetic, simulator-generated telemetry processed by the real detection
> and response code. No real organisation, user, cloud account or malware was involved. Each integration and result
> carries a verification class: `LIVE_LOCAL`, `LIVE_CLOUD`, `SIMULATED`, `CONTRACT_TESTED`, `NOT_RUN`, `BLOCKED`,
> `FAILED`. Nothing in this build is `LIVE_CLOUD`.

## Independent portfolio review

The revised correlation engine limits incident episodes to 30 minutes, prevents unrelated
multi-user linkage, and uses shared raw evidence to associate alerts. The audit reran 455
tests (all passed); historical held-out synthetic grouping accuracy improved from 31.7%
to 70.7%. Raw detection precision/false-positive limitations remain unchanged.
See [portfolio audit and verification evidence](docs/PORTFOLIO_AUDIT.md). The results below
are the original baseline.

## Quick start (Simulation profile)
```bash
make bootstrap     # Python 3.11+; installs requirements.lock
make demo          # 19-step end-to-end incident + failure/rollback path
make serve         # API + dashboard at http://127.0.0.1:8080
make test          # 455 tests with coverage after audit
make evaluate      # full evaluation → evaluation/results, evidence/runs, reports/charts
```

## What's inside
| Area | Delivered |
|---|---|
| Ingestion | 16 native formats (Windows Security, Sysmon, Linux auth, Suricata, Zeek conn/DNS, Falco, Tetragon, CloudTrail, K8s audit, app/API gateway, firewall, VPN, Cowrie, Wazuh, osquery) → NCSE v1.0; dedup, DLQ, redaction, rate limits, retries |
| Detection | 101 rules (A identity … J multi-source), single/threshold/sequence/absence kinds, lifecycle, 202 rule tests, 19 Sigma exports validated with pySigma, YARA |
| Correlation & risk | re-injected detection events for J rules; entity-based incident grouping; 9-component explainable risk with versioned policy |
| Intel & vulns | MISP/STIX import, expiry, confidence gate (≥80 for containment); Nuclei/Greenbone import, exceptions, evidence-based closure |
| Hunting | 30 version-controlled hunts + OpenSearch DSL translation |
| Incidents & response | 13-state lifecycle, closure gates, 20 playbooks, 22 SOAR workflows, approval-gated allowlisted response with verification and rollback/escalation |
| Forensics | evidence hashing/custody/tamper detection, unified timelines, tool-output parsers, safe sample analysis, 10 investigations |
| Platform | REST API (69 operations), RBAC, audit, rate limiting, dashboard, backup/restore |

## Measured results (held-out synthetic dataset; details in [docs/RESULTS.md](docs/RESULTS.md))
| Metric | Value |
|---|---|
| Sequence-level recall / precision / F1 | 97.6% / 68.3% / 80.4% |
| Hard-benign sequence FPR | 38.0% (target ≤5%: **not met**) |
| Alert-level precision | 80.2% (target ≥90%: **not met**) |
| Benign-event FPR | 0.171% |
| Correlation recall | 100% (3/3 expected multi-source detections) |
| Tests / coverage | 452 passed, 0 skipped / 87.12% of `backend/` |
| Throughput (1 vCPU, ingest+detect) | ≈12k events/s |

## Architecture
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (12 Mermaid diagrams).
```mermaid
flowchart LR
  S[Sources] --> I[Ingestion] --> D[Detection] --> C[Correlation] --> R[Risk] --> N[Incidents] --> X[Approval-gated response]
  D -->|detection events| D
  T[Intel/Vulns] --> D & R
  N --> E[Evidence & reports]
```

## Deployment profiles
| Profile | Status |
|---|---|
| Simulation | executed |
| Local Core / Local SOC | BLOCKED here (no container runtime) — `compose.yaml` provided, NOT_RUN |
| Enterprise Lab / Cloud-Kubernetes / Extended DFIR | NOT_RUN / BLOCKED — plan in docs/CLOUD_MIGRATION.md |

## Documentation
`docs/`: ARCHITECTURE, DEPLOYMENT, DETECTION_ENGINEERING, CORRELATION_ENGINE, THREAT_INTELLIGENCE, THREAT_HUNTING,
INCIDENT_RESPONSE, SOAR_ENGINE, DIGITAL_FORENSICS, SECURITY_DESIGN, THREAT_MODEL, TESTING, EVALUATION, RESULTS,
LIMITATIONS, CLOUD_MIGRATION, INTEGRATIONS, TROUBLESHOOTING, api/API_REFERENCE, INTERVIEW_GUIDE, PORTFOLIO_GUIDE,
FINAL_ENGINEERING_REPORT, REQUIREMENTS_TRACEABILITY, adr/.

## Known limitations (short)
No Go/Rust/PowerShell code, React UI, screenshots, OIDC, PostgreSQL run, container tools, cloud deployment or forensic
images; precision/FPR targets missed. Full list: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

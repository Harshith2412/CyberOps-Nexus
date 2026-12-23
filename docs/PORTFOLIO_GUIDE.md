# Portfolio guide

## Why this project
To show end-to-end security operations engineering — ingestion, detection, correlation, prioritisation, response
safety, forensics and honest evaluation — in an environment with no cloud account or container runtime. Everything
ran in a deterministic simulation, and every result states its verification class.

## Problems addressed
Normalising heterogeneous telemetry; stateful detection with out-of-order and duplicate events; correlating weak
signals across identity, endpoint, network, cloud and application data; prioritising with explainable risk; making
automated response safe (approval, verification, rollback); preserving evidence integrity; measuring detection
quality without fooling yourself (separate held-out data, separate labels, explicit units).

## Original components
Ingestion pipeline (16 source parsers), NCSE schema, detection engine + DSL + rule test harness, correlation engine,
risk engine, intel service, vulnerability service, hunting engine with OpenSearch translation, incident service,
response engine + 22 workflows, evidence service, forensic parsers/timelines, simulator, evaluation framework,
REST API (69 operations), dashboard.

## Verified resume bullets (Simulation profile; all numbers from evidence run 20261222T225017Z)
Pick the role's lines; keep "simulated lab" wording.

- **Security / Detection Engineer** — Built a Python detection engine (single, threshold, sequence and
  missing-telemetry rules) and 101 detection rules across 10 domains, each with executable positive/negative tests
  (202/202 passing); exported the portable subset to Sigma and validated 19 rules with pySigma.
- **Detection Engineer** — Evaluated detections on a separately generated held-out synthetic dataset (29.7k events,
  42 attack scenarios, 50 hard-benign sequences): 97.6% scenario recall and 0.17% benign-event FPR. Documented
  68.3% sequence-level precision and its root causes rather than tuning on the test set.
- **Security Automation / SOAR Engineer** — Designed an approval-gated response engine (allowlisted operations,
  dry runs, independent approver, 30-minute approval TTL, idempotency, per-target locking, postcondition
  verification, rollback or escalation) and 22 SOAR workflows; demonstrated containment, recovery and a failed-response
  rollback with escalation in a simulated lab.
- **Incident Response Engineer** — Implemented a 13-state incident lifecycle with role-gated transitions and closure
  requiring evidence plus independent verification; authored 20 incident response playbooks with 15 sections each.
- **DFIR Engineer** — Built evidence management with SHA-256 hashing, write-once storage, chain of custody and tamper
  detection; produced 10 investigation reports from simulated cases that separate observation from interpretation.
- **SOC / Security Operations Engineer** — Built a 69-operation REST API and dashboard with server-side RBAC, audit
  logging and rate limiting; 452 automated tests at 87% coverage of core logic.
- **Threat Hunter** — Wrote 30 hypothesis-driven, version-controlled hunts across identity, endpoint, network, cloud,
  Kubernetes, application and multi-source data, with OpenSearch Query DSL translation.
- **Cloud Security Engineer** — Created CloudTrail and Kubernetes audit detections (public exposure, logging
  interruption, dormant keys, privileged containers, RBAC changes), validated on simulated telemetry (no live cloud).
- **Cybersecurity Analyst** — Built an explainable, versioned risk-scoring model (9 weighted components with decision
  traces) combining asset criticality, identity privilege, threat intel and vulnerability context.

## Talking points on limitations
No Go/Rust/PowerShell, React UI, containers, cloud, OIDC or forensic images; precision and FPR targets missed. See
LIMITATIONS.md — being able to explain these is part of the portfolio value.

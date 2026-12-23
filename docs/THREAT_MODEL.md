# Threat model (STRIDE-oriented)

Assets: detection logic, alerts/incidents, evidence, response capability (highest impact), audit log, credentials.

| # | Threat | Surface | Mitigation in build | Residual risk |
|---|---|---|---|---|
| T1 | Spoofed API caller | API | bearer auth; live profiles fail closed | no OIDC yet |
| T2 | Malicious telemetry triggers destructive response | ingestion → SOAR | alerts cannot execute; human request + independent approval; allowlisted ops | approver error |
| T3 | Log injection / parser exploits | ingestion | per-field typing, schema validation, DLQ, no eval | parser bugs |
| T4 | Telemetry flooding (DoS, alert fatigue) | ingestion | per-source token buckets, dedup, suppression windows | single process |
| T5 | Attacker disables detection | rules API | admin-only; deprecation emits event → NX-I-086 | admin compromise |
| T6 | Evidence tampering | evidence store | write-once files, hashing, custody, NX-I-085 | host root |
| T7 | Self-approval / privilege escalation | approvals | requester≠approver, role separation, TTLs | collusion |
| T8 | Command injection via targets | response | regex allowlists, no shell | — |
| T9 | XXE / SSRF via imports | vuln/intel | defusedxml, no fetching | — |
| T10 | Indicator poisoning | intel | confidence averaging across sources, expiry, ≥80 gate | high-confidence bad feed |
| T11 | Repudiation | all writes | audit log with correlation ids | log stored on same host |
| T12 | Secret leakage in logs | ingestion/DLQ | redaction before storage | unknown secret formats |
| T13 | Race conditions on response | response | per-target lock, DB state check, idempotency | multi-process deployment needs DB locks |
| T14 | Information disclosure | evidence/investigations | role-restricted reads | department scoping not enforced for alerts |

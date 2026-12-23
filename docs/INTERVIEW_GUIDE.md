# Interview guide

Answers describe the implementation as built and the measured results in RESULTS.md.

**1. How does an event get from a raw log to an alert?**

An envelope `{source, raw}` is rate-limited, secrets are redacted, it is fingerprinted (SHA-256 of source + canonical raw) for dedup, parsed by a source parser, its timestamp normalised to UTC, enriched with asset/identity/zone context, schema-validated, then processed by the detection engine, which looks up candidate rules by `event_category`. Any failure goes to the dead-letter queue with a reason.

**2. Why did you write your own engine instead of using Wazuh/Sigma rules?**

The goal was original, testable engineering that runs without infrastructure. The engine gives me control over event-time windows, late events, alert dedup and correlation. I still export the 19 portable single-event rules to Sigma and validate them with pySigma, and parse Wazuh alerts as an input.

**3. How do threshold rules handle out-of-order events?**

Per rule and group key, matching events are inserted into a list sorted by event time (bisect). The window is evaluated around the newest event, so arrival order doesn't matter within the allowed lateness (600 s). Events older than the watermark minus lateness are rejected for stateful rules and counted as `late_rejected`.

**4. How are sequences matched?**

Each event records which steps it satisfies. A dynamic programme over the time-sorted buffer keeps, for every step, the chain with the latest possible start, never reusing an event for two steps, and accepts the chain only if first-to-last fits within the window.

**5. How do you detect missing telemetry?**

Absence rules track the last heartbeat per host. They alert when the next heartbeat arrives after a gap above `max_gap`, and at checkpoints every 300 s of event time, once per gap.

**6. How does multi-source correlation work?**

Every new, non-duplicate alert from categories A–I is re-injected as a `detection` event carrying entities and source event ids. Category J rules are ordinary sequence/threshold rules over those events, e.g. NX-J-091: auth anomaly then privilege change for the same user within 2 h.

**7. How do you prevent duplicates from inflating risk?**

Three layers: identical raw records are dropped at ingestion; repeated matches merge into the open alert within the suppression window (and are not re-injected); risk and group confidence count distinct rules, not alerts. Tests assert one alert vs six duplicates give the same score.

**8. Why not link alerts by hostname everywhere?**

Domain logon events carry the DC as hostname. Linking identity alerts by it merged unrelated users into one incident, so identity alerts link by user and only host-centric categories link by host.

**9. What were the held-out results?**

Sequence-level recall 97.6%, precision 68.3%, F1 80.4%, hard-benign FPR 38%; alert precision 80.2%; benign-event FPR 0.171%. Precision and sequence FPR miss the targets; all FPs come from five identity/network/data rules on deliberately ambiguous benign activity.

**10. Why report a 38% false-positive rate?**

Because it's what the evaluation measured. The hard-benign set was designed to stress travel, on-call, new-SaaS and coincident-burst cases. Hiding it or tuning on the held-out set would make the numbers meaningless.

**11. What is your unit of evaluation?**

Primary: labelled sequences (42 scenarios + 50 hard-benign), one confusion matrix for precision/recall/F1/FPR. Alert-level and event-level metrics are reported separately with their own denominators and never combined.

**12. How do you keep labels away from detection?**

The simulator returns labels separately; datasets are stored as `envelopes.jsonl` vs `labels.json`; a test asserts that scenario ids never appear in the detection input.

**13. How is risk computed?**

A versioned policy of nine components normalised to [0,1]: severity, confidence, asset criticality, identity privilege, exposure, TI confidence, max open CVSS/10, distinct-rule correlation strength and department impact. Score = 100·Σwᵢcᵢ/Σwᵢ, with a per-component trace; missing inputs use 0.5 and are listed. Weights are judgement, not validated, and scores never authorize actions.

**14. Can a low-confidence indicator trigger containment?**

No. Indicator justifications must be active with confidence ≥80. Conflicting sources are averaged, and sandbox-derived indicators enter at 40. Tests cover low-confidence, expired and revoked cases.

**15. What stops a malicious alert from executing commands?**

Nothing executes from alerts. Operations are a fixed allowlist of functions; targets and parameters are regex-validated without shell metacharacters; a human requests, a different human approves, an operator executes.

**16. Walk through the approval model.**

Request → dry run (current state, intended change, impact, reversibility) → independent approval (approver ≠ requester, approver role, 30-min TTL; requests older than 24 h can't be approved) → execution under a per-target lock → independent postcondition check.

**17. What happens when containment fails?**

Transient errors are retried a bounded number of times; timeouts aren't retried. If the postcondition fails, reversible operations restore the pre-execution snapshot and confirm consistency, otherwise the job escalates. SCN-42 demonstrates this: post-apply state change → rollback → SOAR-21 escalates the incident.

**18. Which operations can't be rolled back?**

Session revocation (the user just re-authenticates) and public-bucket remediation (rollback would re-expose data). Both escalate with a documented compensation.

**19. How is concurrency handled?**

Response jobs use idempotency keys, terminal jobs are never re-run, and a per-target lock plus a DB check stop concurrent jobs on one target. Incidents use optimistic locking on a version column (HTTP 409).

**20. How do you guarantee evidence integrity?**

SHA-256 at collection, write-once read-only files with server-generated names, custody records for every access/transfer/copy/export, re-hash on verify, export refused for mismatches, and a self-detection rule (NX-I-085) on integrity failures. It's lab practice, not legally certified.

**21. Did you analyse memory images?**

No. Volatility output parsing is contract-tested against a hand-written fixture in its JSON format. No memory image was available, so live verification remains outstanding and is documented.

**22. How do you handle malware safely?**

Only declared-benign samples can be registered; they're hashed, typed and YARA-scanned (yara-python, live); CAPE report ingestion is tested on a format fixture; detonation raises an error by design.

**23. How does the platform protect itself?**

Fail-closed auth outside simulation, server-side RBAC on every route, audit log with correlation ids, rate limiting, input validation, defusedxml, no URL fetching, parameterised SQL, redaction. The platform detects tampering with itself: rule disablement, unapproved executions, rejected closures and evidence mismatches all fire rules.

**24. What negative security tests exist?**

Unauthorized roles can't modify rules, read investigations/evidence, approve their own actions, execute without approval, suppress alerts, modify incidents as auditors, or inject commands; path traversal returns 404; live profiles return 503; rate limit returns 429.

**25. What are the test numbers?**

452 tests, all passing, 0 skipped; 202 are parameterized rule cases (positive + negative for each of 101 rules). Line coverage of `backend/` is 87.12% with no exclusions.

**26. How fast is it?**

On a 1-vCPU sandbox: ~11–12k events/s for ingestion + detection, ~19.4k events/s for ingestion only, median per-event detection latency ≈0.013 ms. Single Python process; not a SIEM-scale claim.

**27. How are MTTD and MTTR measured?**

MTTD: from scenario onset to the event-time watermark when the first attributed alert was created (median 0 s because most detections are single-event; p95 ≈225 s). MTTR: declaration to closure on the simulated clock with human steps modeled at 120 s, so it measures the model. Unresolved incidents are listed, not dropped.

**28. What would you do to reach 90% precision?**

Add context instead of loosening thresholds: travel/HR feeds for unfamiliar-source and off-hours logons, domain first-seen/age for new domains, per-user adaptive baselines, and require corroboration before low-severity identity alerts become incidents. Then re-measure on a new held-out set.

**29. Which integrations are actually live?**

LIVE_LOCAL: the Nexus core, SQLite, YARA, pySigma, the Prometheus-format endpoint. SIMULATED: Zeek, Tetragon, CloudTrail, K8s audit, Cowrie formats. CONTRACT_TESTED: Wazuh, osquery, Suricata, Falco, MISP, STIX, Volatility, TSK, Plaso, CAPE, Nuclei, Greenbone. Everything else is BLOCKED or NOT_RUN — no LIVE_CLOUD.

**30. What's the biggest architectural weakness?**

Single-process, in-memory engine state. Scaling needs partitioning by group key over Kafka, durable state stores for windows, and PostgreSQL row locking for response jobs.

**31. What bugs did evaluation catch?**

Recovery validation failed correctly released endpoints; multi-source hunts matched nothing because re-injected detection events weren't stored; response parameters rejected group names with spaces; a chart computed a percentile per data point (2 min → 13 s). All were fixed and covered by tests.

**32. What's missing versus the original brief?**

Go/Rust/PowerShell components, a React/TypeScript UI, screenshots, OIDC, PostgreSQL, every container-based tool, cloud deployment, real forensic images, and precision/FPR targets. All are listed in LIMITATIONS.md.

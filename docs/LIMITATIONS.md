# Limitations and unverified capabilities

## Environment-imposed (BLOCKED / NOT_RUN)
- No container runtime, Go, Rust or PowerShell: Wazuh, OpenSearch, Kafka, Fluent Bit/Vector, Keycloak, PostgreSQL,
  Prometheus/Grafana, Shuffle, DFIR-IRIS, Velociraptor, Hayabusa, Timesketch, Autopsy, CAPE, Ghidra, Arkime, Atomic Red
  Team and Caldera were **not run**. Parsers/adapters exist for many and are contract-tested on fixtures.
- **Go, Rust and PowerShell components were not written** (prompt requirement unmet): no toolchain to build/test
  them, and untested code would contradict the results-integrity rules.
- No cloud account: all cloud and Kubernetes telemetry is simulated; nothing is LIVE_CLOUD.
- No browser: no dashboard screenshots exist.
- Dashboard is vanilla JavaScript, not React/TypeScript.
- Persistence is SQLite; the PostgreSQL path is untested.
- OIDC token validation is not implemented; non-simulation profiles fail closed.

## Detection quality
- Held-out precision (68.3% sequence / 80.2% alert) and hard-benign FPR (38%) miss the targets. Improvements:
  HR/travel context feed for NX-A-007/A-008; domain first-seen/age enrichment for NX-C-025; per-user adaptive
  thresholds for NX-A-001/NX-H-074; requiring corroboration before paging on low-severity identity rules.
- Missed held-out scenario: SCN-34 (7 API login failures, under the threshold of 8).
- Incident grouping merges scenarios sharing identities within 4 h (31.7% grouping accuracy held-out).
- Sequence rules are order-sensitive; NX-J-096 only counts endpoint corroboration.
- Name-based allowlists can be evaded by renaming binaries.

## Process
- Forensic investigations analyse synthetic telemetry only; no memory/disk images.
- Risk weights are engineering judgement, not statistically validated.
- Department scoping of alerts/incidents per analyst is not enforced (all analysts see all alerts).
- Single-process design; horizontal scaling and Kafka consumer semantics are untested.
- Tool versions for external integrations are unpinned pending upstream verification.

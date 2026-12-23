# Testing

`make test` → pytest with JUnit (`reports/test_results.xml`) and coverage JSON (`reports/coverage_report.json`).

| Suite | Path | Contents |
|---|---|---|
| Detection | tests/detection | 2 parameterized cases per rule (positive/negative) = 202, plus metadata/validation tests |
| Unit | tests/unit | parsers (18 formats), DLQ reasons, redaction, timestamps, rate limiting, sink retries, enrichment, risk, intel, vulnerabilities, incidents |
| Correlation | tests/correlation | thresholds/boundaries, windows, out-of-order, lateness, duplicates, sequences, suppression, lifecycle, absence, J-rules, grouping, confidence |
| Response | tests/response | every operation, approvals, self-approval, expiry, idempotency, retries, timeouts, rollback, rollback failure, irreversible escalation, scope, injection, IOC gate, concurrency, recovery |
| Forensics | tests/forensics | evidence hashing/custody/tamper/export, tool-output parsers, YARA, sandbox ingest, timelines |
| Security | tests/security | API negative tests (see SECURITY_DESIGN.md) |
| Integration | tests/integration | SOAR workflows, OpenSearch translation, reports |
| E2E | tests/e2e | determinism, label separation, dataset size, full pipeline, demo chain, hunts, backup/restore, Sigma/pySigma |

Measured: **452 tests, 452 passed**, 0 skipped; **87.12%** line coverage of `backend/` (no exclusions). Counting
disclosure: 202 of the 452 are parameterized rule cases. Skipped tests would not be counted as passed.

Also run locally: `ruff check .` (clean), `bandit -r backend` (0 findings). Not available: gitleaks, Semgrep, Trivy,
OSV-Scanner, Syft (CI only, NOT_RUN).

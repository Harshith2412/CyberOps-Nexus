# BUILD_STATE

Last updated: 2026-12-22 (evidence run 20261222T225017Z).

## Completed milestones
1. Environment inspection (Python 3.12.3, 1 vCPU, 3.9 GiB RAM; no Podman/Docker, Go, Rust, PowerShell, browser).
2. Schema, ingestion (16 formats), enrichment, DLQ.
3. Detection engine + 101 rules + rule test harness (202/202).
4. Simulator (inventory, benign, 42 scenarios, 50 hard-benign, dev/held-out, delivery disorder).
5. Correlation, risk, intel, vulnerabilities, incidents, evidence, response engine, 22 workflows, 20 playbooks.
6. Hunting (30) + OpenSearch translation; forensics parsers, YARA, sandbox report ingestion.
7. Evaluation runner, investigations, ATT&CK layer, charts, evidence run.
8. REST API (69 ops), RBAC, dashboard, CLI, Makefile; backup/restore.
9. Tests (452), coverage 87.12%, ruff/bandit clean; Sigma export (19 validated).
10. Documentation; packaging.

## Integration status
See docs/INTEGRATIONS.md (LIVE_LOCAL: core, SQLite, YARA, pySigma, Prometheus-format endpoint; others SIMULATED,
CONTRACT_TESTED, NOT_RUN or BLOCKED; none LIVE_CLOUD).

## Remaining requirements
Go/Rust/PowerShell components; React/TS UI; screenshots; OIDC; PostgreSQL; all container-based tools; cloud and
enterprise lab; forensic images; precision/FPR targets; CI execution on GitHub. See docs/LIMITATIONS.md.

## Known issues
Incident grouping merges scenarios that share identities within 4 h; NX-J-096 order/coverage limits; department
scoping not enforced for alert visibility.

## Reproduce current results
```bash
make bootstrap && make test && make evaluate && make report && make demo && make restore-demo && make package
```

## Resuming development
Start with docs/FINAL_ENGINEERING_REPORT.md §6. Regenerate docs with `make report` after any evaluation change; never
edit docs/RESULTS.md by hand.

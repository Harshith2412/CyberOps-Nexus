# Security design of CyberOps Nexus itself

- **Authentication**: bearer tokens. Simulation profile uses fictional static tokens; any other profile returns 503
  (fail closed). Keycloak/OIDC validation is **not implemented** (known gap; BLOCKED without a Keycloak instance).
- **Authorization**: server-side permission map (`backend/auth/rbac.py`) for roles analyst, investigator, operator,
  approver, admin, auditor, ingest, plus domain checks in services (transition roles, self-approval, evidence roles,
  risk-policy admin-only). Every route calls `auth()`.
- **Audit**: `audit_log` table — actor, roles, action, resource, outcome, correlation id. Denied requests are audited.
  No route updates or deletes audit or evidence records.
- **Input validation**: schema validation of events; regex allowlists for response targets/parameters; evidence
  type allowlist and size limit; base64 validation; pagination bounds; path parameters for files restricted to
  `DFIR-NN` / `IR-NN` patterns (path traversal → 404).
- **Command execution**: none. Response operations are fixed functions on an adapter.
- **SSRF**: no endpoint fetches user-supplied URLs; URL indicators are stored, never retrieved.
- **XML**: `defusedxml` plus explicit DTD/entity rejection (XXE test).
- **Secrets**: redaction of password/token/key fields and inline `password=` patterns before storage and in the DLQ;
  `.env` excluded; no real credentials in the repository.
- **Rate limiting** per principal; correlation ids sanitised; `nosniff`, `no-store` headers; server binds to
  127.0.0.1 by default.
- **SQL**: parameterised queries only (one reviewed fixed-fragment concatenation, annotated).
- **Static analysis**: ruff (incl. flake8-bandit rules) clean. bandit on `backend/`: 0 findings (one annotated false
  positive). bandit on `cli/`: 6 LOW findings (B404/B603 `subprocess` use) — reviewed: fixed argv lists, no shell,
  container profile restricted by argparse `choices`; reports in `reports/bandit_*.json`.
- **Not available here**: gitleaks, Trivy, Syft, OSV-Scanner, Semgrep — defined in CI (NOT_RUN); `make security-check`
  exits 2 rather than passing when gitleaks is absent.

Negative tests (`tests/security/test_api_security.py`) show unauthorized users cannot modify rules, read restricted
investigations/evidence, alter evidence/audit, self-approve, run arbitrary commands, suppress alerts, modify
incidents as auditors, or act on out-of-scope assets.

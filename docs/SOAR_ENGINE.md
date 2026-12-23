# SOAR engine

## Workflows (`backend/response/workflows.py`)
| ID | Workflow | Mode |
|---|---|---|
| SOAR-01..04 | enrichment, TI lookup, asset criticality, vulnerability correlation | automated |
| SOAR-05..08 | incident creation (idempotent), severity reassessment, task assignment, notification | automated |
| SOAR-09..18 | endpoint isolate/release, session revoke, account suspend, privileged membership removal, destination block/unblock, (simulated) key deactivation, (simulated) bucket remediation, workload isolation | **approval required** — creates request + dry run only |
| SOAR-19 | evidence collection and hashing | automated |
| SOAR-20 | recovery validation (independent re-observation; contained-then-released targets validated via the release job) | automated |
| SOAR-21 | failed-response escalation | automated |
| SOAR-22 | hardening recommendations (proposed, never auto-applied, each traceable to alerts/assets/jobs) | automated |

## Safety properties (all tested)
- Only allowlisted `Operation`s exist; no generic command execution path. Targets and parameters are regex-validated
  (no shell metacharacters); unknown/missing parameters rejected.
- Targets must exist in the environment scope; out-of-scope targets rejected and audited.
- Justification: indicator (active, confidence ≥80) or analyst (evidence ids + rationale).
- Separate requester / approver / executor roles; self-approval refused; approvals expire (30 min); requests expire
  (24 h); refused executions emit `response_unapproved_attempt` → NX-I-088.
- Idempotency keys; terminal jobs are never re-run; per-target lock + DB check prevent concurrent execution.
- Bounded retries for transient errors; timeouts are not blindly retried (state unknown).
- Postcondition checked through an independent `observe()` read. Failure → restore pre-execution snapshot (reversible
  operations) and confirm consistency, else escalate. Irreversible operations (session revocation; bucket remediation,
  whose rollback would re-expose data) escalate with a documented compensation instead of rolling back.
- Persistent job state (`response_jobs`), full step log, audit entries.
- Alerts never execute anything: automation can only *request*.

## Adapters
`SimulatedEnvironment` is the only adapter in this build (SIMULATED). Real adapters must implement `observe`,
`apply`, `restore` for each operation; the engine logic does not change. Shuffle and DFIR-IRIS synchronisation are
NOT_RUN.

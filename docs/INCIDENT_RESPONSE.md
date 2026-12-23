# Incident response

Lifecycle and transitions: ARCHITECTURE.md §5, enforced by `backend/incidents/service.py` with per-state role
requirements and optimistic concurrency (version column; concurrent writers get HTTP 409).

Closure gates:
- disposition required (`true_positive`, `false_positive`, `benign_true_positive`, `escalated_closure`);
- ≥1 evidence record;
- true positives require a passed independent verification;
- false/benign closures require a rationale note;
- `escalated_closure` allowed only to administrators with a justification (may close without evidence).
Rejected closures emit `incident_closure_rejected`, detected by NX-I-087.

Incident record: id, severity, owner, assets, users, alerts, rules, risk trace, intel, vulnerabilities, notes,
tasks, evidence ids, approvals/jobs, verification, recommendations, lessons learned, timeline (separate table).

Playbooks: 20 YAML files in `playbooks/` (IR-01…IR-20), each with the 15 required sections, generated from
`scripts/gen_playbooks.py`. Every detection rule references a playbook and every rule appears in at least one
playbook's trigger list (checked in development).

Exercised end-to-end (both datasets): SCN-16 and SCN-41 (endpoint containment → release → verified recovery → closure),
SCN-38 (privileged membership removal → closure), SCN-42 (failed verification → rollback → escalation).

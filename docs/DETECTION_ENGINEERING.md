# Detection engineering

## Rule model
Rules live in `detections/rules/<category>.yaml` (categories A–J). Required fields (enforced by `rule_from_dict`):
`id, name, description, kind, severity, confidence, telemetry, playbook, false_positives, investigation,
limitations, tests` plus `attack` (or an `operational_category` for controls that are not adversary techniques).
Kinds:
- **single** — one event matches all conditions.
- **threshold** — ≥N matching events (or N distinct values of `distinct`) per `group_by` key within `window` seconds.
- **sequence** — ordered `steps` per key within `window`; matched with a latest-start dynamic programme so the
  shortest valid chain is found and an event never fills two steps.
- **absence** — missing telemetry: heartbeat gap > `max_gap`, evaluated on the next heartbeat and at periodic
  checkpoints (every 300 s of event time).

Category J (multi-source) rules run over *detection events*: each new, non-duplicate alert from categories A–I is
re-injected as an NCSE `detection` event carrying the alert's entities and source event ids. Duplicate merges are not
re-injected, so repeated observations cannot inflate correlation.

### Condition DSL
`[field, op, value]`; fields may be dotted, a list (tuple comparison) or `asset.*` / `identity.*` (inventory lookup).
Operators: `eq ne in nin gt gte lt lte contains startswith regex exists missing in_ref nin_ref not_approved
startswith_ref not_suffix_ref nin_baseline ne_baseline outside_hours ioc vuln_gte nin_ref_map any`.
Missing values evaluate to *false* except for `missing`/`not_approved` (so "change id absent" counts as unapproved).
Baseline operators return false when no baseline exists — the rule abstains rather than guessing.

## Lifecycle
`draft → reviewed → tested → enabled → monitored ⇄ tuned → deprecated`, enforced by `DetectionEngine.set_status`.
Only `enabled/monitored/tuned` rules execute. Deprecation through the API emits a `rule_disabled` event; without an
approval reference rule NX-I-086 fires (the platform detects tampering with itself).

## Validation
Every rule carries positive and negative fixtures. `backend/detection/testing.py` expands them (repeats, spacing,
field variation), enriches and **schema-validates** them, and runs them through a fresh engine holding only that rule.
Result: 202/202 cases pass (`tests/detection/test_rules.py`, parameterized: 2 cases per rule).

Separately, the rules are evaluated end-to-end on the simulator's dev and held-out datasets (EVALUATION.md). The
held-out set was never used for tuning.

## Portability
`scripts/export_sigma.py` exports the 19 single-event rules that use only portable operators to Sigma and validates
each with pySigma (LIVE_LOCAL). The other 82 depend on Nexus context (inventory, baselines, intel, state) and are
listed with reasons in `detections/sigma/EXPORT_REPORT.json`. YARA rules for safe samples: `detections/yara/`.

## Tuning record
Changes made during development on the **dev** set only: NX-C-025 grouped by source (was per-domain, producing an
alert per random subdomain); NX-F-051 also matches rejected admissions (attempts matter). Known noisy rules on hard-
benign data: NX-A-007, NX-A-008, NX-C-025 (see RESULTS.md); they are intentionally low/medium severity and feed
correlation rather than paging.

Catalog: [detections/RULE_CATALOG.md](detections/RULE_CATALOG.md). ATT&CK: [ATTACK_COVERAGE.md](ATTACK_COVERAGE.md).

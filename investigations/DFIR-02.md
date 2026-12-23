# DFIR-02: Unauthorized privileged group modification

**Verification class:** SIMULATED (synthetic telemetry from scenario `SCN-05`; no real systems or users).

## Executive summary
Scenario `SCN-05` produced 1 source event(s). 1 detection(s) fired (NX-A-005). Case state: new_alert.

## Incident background
Unapproved privileged membership detected.

## Investigation hypothesis
The activity represents unauthorized privileged group modification rather than legitimate use.

## Evidence inventory
- `EVD-836caefd8edd467b` alert_bundle sha256 `2c741773b899772511173b0e33ca281d9f5acb9018b5d75808238b867d209b0b`

## Collection methodology
Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: all valid.

## Timeline (event time, UTC)
- 2026-11-03T08:35:00.000Z [event] iam group_member_added user_id=dana.ortiz hostname=DC-01 outcome=success
- 2026-11-03T08:35:00.000Z [detection] NX-A-005 Unexpected privileged group membership (critical)
- 2026-11-03T18:07:13.491Z [evidence] alert_bundle sha256=2c741773b8997725...

## Directly observed (from evidence)
- 2026-11-03T08:35:00.000Z: rule NX-A-005 (Unexpected privileged group membership) fired on 1 source event(s); entities: user_id=dana.ortiz, hostname=DC-01

## Interpretation (analyst assessment, not direct observation)
- The observations are consistent with unauthorized privileged group modification; this is a simulated lab case and the scenario label (held separately from detection input) confirms it was injected deliberately.

## Assessment of scope
- Entities involved: ['DC-01', 'dana.ortiz']

## Alternative explanations
- Emergency access granted outside the approved-admin list.

## Response recommendations
- Follow playbook(s) ['IR-03'].

## Recovery verification
- No containment was exercised for this case.

## Known limitations
- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).
- Findings demonstrate the investigation workflow, not real adversary behaviour.

# DFIR-08: Suspicious container workload observation

**Verification class:** SIMULATED (synthetic telemetry from scenario `SCN-31`; no real systems or users).

## Executive summary
Scenario `SCN-31` produced 1 source event(s). 2 detection(s) fired (NX-B-012, NX-F-055). Case state: new_alert.

## Incident background
Synthetic unexpected workload runtime event.

## Investigation hypothesis
The activity represents suspicious container workload observation rather than legitimate use.

## Evidence inventory
- `EVD-f5914457943940b3` alert_bundle sha256 `224e590bbc387210c42e4bbb207f7bdbba7d8b5a9c018e2d788862d0dde0e30b`

## Collection methodology
Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: all valid.

## Timeline (event time, UTC)
- 2026-11-03T11:37:00.000Z [event] container process_exec hostname=payments-api process_name=sh workload_id=payments-api outcome=success
- 2026-11-03T11:37:00.000Z [detection] NX-B-012 Unexpected parent-child process relationship (high)
- 2026-11-03T11:37:00.000Z [detection] NX-F-055 Container process activity outside baseline (high)
- 2026-11-03T18:07:13.491Z [evidence] alert_bundle sha256=224e590bbc387210...

## Directly observed (from evidence)
- 2026-11-03T11:37:00.000Z: rule NX-B-012 (Unexpected parent-child process relationship) fired on 1 source event(s); entities: hostname=payments-api, workload_id=payments-api
- 2026-11-03T11:37:00.000Z: rule NX-F-055 (Container process activity outside baseline) fired on 1 source event(s); entities: hostname=payments-api, workload_id=payments-api

## Interpretation (analyst assessment, not direct observation)
- The observations are consistent with suspicious container workload observation; this is a simulated lab case and the scenario label (held separately from detection input) confirms it was injected deliberately.

## Assessment of scope
- Entities involved: ['payments-api']

## Alternative explanations
- Health-check scripts not in baseline.
- Office macros used legitimately by finance teams.

## Response recommendations
- Follow playbook(s) ['IR-04', 'IR-16'].

## Recovery verification
- No containment was exercised for this case.

## Known limitations
- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).
- Findings demonstrate the investigation workflow, not real adversary behaviour.

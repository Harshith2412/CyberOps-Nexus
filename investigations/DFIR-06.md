# DFIR-06: Synthetic compromised cloud identity incident

**Verification class:** SIMULATED (synthetic telemetry from scenario `SCN-24`; no real systems or users).

## Executive summary
Scenario `SCN-24` produced 1 source event(s). 1 detection(s) fired (NX-D-035). Case state: escalated.

## Incident background
Simulated inactive access key usage.

## Investigation hypothesis
The activity represents synthetic compromised cloud identity incident rather than legitimate use.

## Evidence inventory
- `EVD-5c35b5a4c3f64fb4` alert_bundle sha256 `892a305f79257719b3b2870503958950789bc783eb44badff35758777cd8edfa`

## Collection methodology
Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: all valid.

## Timeline (event time, UTC)
- 2026-11-03T10:48:00.000Z [event] cloud api_call user_id=billing-bot source_ip=203.0.113.77 cloud_action=ListBuckets outcome=success
- 2026-11-03T10:48:00.000Z [detection] NX-D-035 Unexpected use of a dormant access key (high)
- 2026-11-03T17:26:13.491Z [evidence] alert_bundle sha256=892a305f79257719...
- 2026-11-03T17:30:13.491Z [response] deactivate_access_key on AKIAEXAMPLEDORMANT02 -> rolled_back

## Directly observed (from evidence)
- 2026-11-03T10:48:00.000Z: rule NX-D-035 (Unexpected use of a dormant access key) fired on 1 source event(s); entities: user_id=billing-bot, source_ip=203.0.113.77

## Interpretation (analyst assessment, not direct observation)
- The observations are consistent with synthetic compromised cloud identity incident; this is a simulated lab case and the scenario label (held separately from detection input) confirms it was injected deliberately.

## Assessment of scope
- Entities involved: ['billing-bot']

## Alternative explanations
- Rarely used legitimate automation (should be removed from dormant list).

## Response recommendations
- Follow playbook(s) ['IR-12'].

## Recovery verification
- No containment was exercised for this case.

## Known limitations
- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).
- Findings demonstrate the investigation workflow, not real adversary behaviour.

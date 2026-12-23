# DFIR-05: Suspicious network connection investigation

**Verification class:** SIMULATED (synthetic telemetry from scenario `SCN-20`; no real systems or users).

## Executive summary
Scenario `SCN-20` produced 1 source event(s). 1 detection(s) fired (NX-C-028). Case state: new_alert.

## Incident background
Synthetic intelligence indicator match.

## Investigation hypothesis
The activity represents suspicious network connection investigation rather than legitimate use.

## Evidence inventory
- `EVD-aebef09b0cf74326` alert_bundle sha256 `575258fcbb22babe64577f6f1d8d02c00806278f8d95ff19b59baba9a29587a9`

## Collection methodology
Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: all valid.

## Timeline (event time, UTC)
- 2026-11-03T10:20:00.000Z [event] network connection hostname=WS-INF-12 source_ip=10.10.0.22 destination_ip=198.51.100.66 outcome=success
- 2026-11-03T10:20:00.000Z [detection] NX-C-028 Connection to a threat-intelligence indicator (high)
- 2026-11-03T17:36:13.491Z [response] block_destination on 198.51.100.66 -> expired
- 2026-11-03T18:07:13.491Z [evidence] alert_bundle sha256=575258fcbb22babe...

## Directly observed (from evidence)
- 2026-11-03T10:20:00.000Z: rule NX-C-028 (Connection to a threat-intelligence indicator) fired on 1 source event(s); entities: hostname=WS-INF-12, source_ip=10.10.0.22

## Interpretation (analyst assessment, not direct observation)
- The observations are consistent with suspicious network connection investigation; this is a simulated lab case and the scenario label (held separately from detection input) confirms it was injected deliberately.

## Assessment of scope
- Entities involved: ['WS-INF-12']

## Alternative explanations
- Stale or shared-hosting indicators (expired IOCs are ignored).

## Response recommendations
- Follow playbook(s) ['IR-09'].

## Recovery verification
- No containment was exercised for this case.

## Known limitations
- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).
- Findings demonstrate the investigation workflow, not real adversary behaviour.

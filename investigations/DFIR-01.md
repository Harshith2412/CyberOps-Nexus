# DFIR-01: Suspicious user authentication

**Verification class:** SIMULATED (synthetic telemetry from scenario `SCN-06`; no real systems or users).

## Executive summary
Scenario `SCN-06` produced 1 source event(s). 1 detection(s) fired (NX-A-008). Case state: no incident (below incident threshold).

## Incident background
Unexpected authentication source detected.

## Investigation hypothesis
The activity represents suspicious user authentication rather than legitimate use.

## Evidence inventory
- `EVD-be6812e272e74c74` log_extract sha256 `d3ea20d624fc73876adcd64287864929dfc9cedef713853b2d0e057c5836ea58`

## Collection methodology
Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: all valid.

## Timeline (event time, UTC)
- 2026-11-03T08:42:00.000Z [event] authentication logon user_id=fatima.khan hostname=DC-01 source_ip=192.0.2.55 outcome=success
- 2026-11-03T08:42:00.000Z [detection] NX-A-008 Authentication from an unfamiliar source (medium)
- 2026-11-03T18:07:13.491Z [evidence] log_extract sha256=d3ea20d624fc7387...

## Directly observed (from evidence)
- 2026-11-03T08:42:00.000Z: rule NX-A-008 (Authentication from an unfamiliar source) fired on 1 source event(s); entities: user_id=fatima.khan, hostname=DC-01, source_ip=192.0.2.55

## Interpretation (analyst assessment, not direct observation)
- The observations are consistent with suspicious user authentication; this is a simulated lab case and the scenario label (held separately from detection input) confirms it was injected deliberately.

## Assessment of scope
- Entities involved: ['DC-01', 'fatima.khan']

## Alternative explanations
- New laptop, hotel networks, DHCP churn.

## Response recommendations
- Follow playbook(s) ['IR-01'].

## Recovery verification
- No containment was exercised for this case.

## Known limitations
- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).
- Findings demonstrate the investigation workflow, not real adversary behaviour.

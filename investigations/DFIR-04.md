# DFIR-04: Designated file integrity incident

**Verification class:** SIMULATED (synthetic telemetry from scenario `SCN-11`; no real systems or users).

## Executive summary
Scenario `SCN-11` produced 1 source event(s). 1 detection(s) fired (NX-B-020). Case state: no incident (below incident threshold).

## Incident background
Designated test file integrity change.

## Investigation hypothesis
The activity represents designated file integrity incident rather than legitimate use.

## Evidence inventory
- `EVD-4eeed2dc0d334f8f` log_extract sha256 `2b3cc0bc86cd5918dac1cd3f64e17f5749a142da130755ded92bf75d66616af7`

## Collection methodology
Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: all valid.

## Timeline (event time, UTC)
- 2026-11-03T09:17:00.000Z [event] file integrity_mismatch hostname=srv-file-01 file_path=/opt/nexus-test/designated.conf outcome=success
- 2026-11-03T09:17:00.000Z [detection] NX-B-020 Endpoint file-integrity deviation (medium)
- 2026-11-03T18:07:13.491Z [evidence] log_extract sha256=2b3cc0bc86cd5918...

## Directly observed (from evidence)
- 2026-11-03T09:17:00.000Z: rule NX-B-020 (Endpoint file-integrity deviation) fired on 1 source event(s); entities: hostname=srv-file-01

## Interpretation (analyst assessment, not direct observation)
- The observations are consistent with designated file integrity incident; this is a simulated lab case and the scenario label (held separately from detection input) confirms it was injected deliberately.

## Assessment of scope
- Entities involved: ['srv-file-01']

## Alternative explanations
- Patch installs touching monitored binaries.

## Response recommendations
- Follow playbook(s) ['IR-07'].

## Recovery verification
- No containment was exercised for this case.

## Known limitations
- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).
- Findings demonstrate the investigation workflow, not real adversary behaviour.

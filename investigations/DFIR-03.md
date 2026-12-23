# DFIR-03: Unexpected endpoint process activity

**Verification class:** SIMULATED (synthetic telemetry from scenario `SCN-10`; no real systems or users).

## Executive summary
Scenario `SCN-10` produced 1 source event(s). 2 detection(s) fired (NX-B-011, NX-B-012). Case state: new_alert.

## Incident background
Synthetic unusual parent-child process event.

## Investigation hypothesis
The activity represents unexpected endpoint process activity rather than legitimate use.

## Evidence inventory
- `EVD-b0cb6b5a37074fe4` alert_bundle sha256 `68042654f302d2317a66a74766337b212ef863947bcff2c16d04957a82992a4d`

## Collection methodology
Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: all valid.

## Timeline (event time, UTC)
- 2026-11-03T09:10:00.000Z [event] process process_start user_id=kofi.mensah hostname=WS-HUM-06 process_name=powershell.exe file_path=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe outcome=success
- 2026-11-03T09:10:00.000Z [detection] NX-B-011 Unapproved process execution (medium)
- 2026-11-03T09:10:00.000Z [detection] NX-B-012 Unexpected parent-child process relationship (high)
- 2026-11-03T18:07:13.491Z [evidence] alert_bundle sha256=68042654f302d231...

## Directly observed (from evidence)
- 2026-11-03T09:10:00.000Z: rule NX-B-011 (Unapproved process execution) fired on 1 source event(s); entities: user_id=kofi.mensah, hostname=WS-HUM-06
- 2026-11-03T09:10:00.000Z: rule NX-B-012 (Unexpected parent-child process relationship) fired on 1 source event(s); entities: user_id=kofi.mensah, hostname=WS-HUM-06

## Interpretation (analyst assessment, not direct observation)
- The observations are consistent with unexpected endpoint process activity; this is a simulated lab case and the scenario label (held separately from detection input) confirms it was injected deliberately.

## Assessment of scope
- Entities involved: ['WS-HUM-06', 'kofi.mensah']

## Alternative explanations
- Newly rolled-out software not yet on the allowlist.
- Office macros used legitimately by finance teams.

## Response recommendations
- Follow playbook(s) ['IR-04'].

## Recovery verification
- No containment was exercised for this case.

## Known limitations
- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).
- Findings demonstrate the investigation workflow, not real adversary behaviour.

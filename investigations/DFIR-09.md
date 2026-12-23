# DFIR-09: Suspicious application access activity

**Verification class:** SIMULATED (synthetic telemetry from scenario `SCN-35`; no real systems or users).

## Executive summary
Scenario `SCN-35` produced 4 source event(s). 1 detection(s) fired (NX-G-063). Case state: new_alert.

## Incident background
Cross-tenant application access denied.

## Investigation hypothesis
The activity represents suspicious application access activity rather than legitimate use.

## Evidence inventory
- `EVD-35193767b6974abd` alert_bundle sha256 `a628f91c5c44e9f1d65ed32425376e707ff5c26f350a161b97679f032538d7fe`

## Collection methodology
Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: all valid.

## Timeline (event time, UTC)
- 2026-11-03T12:05:00.000Z [event] application api_request user_id=dev.patel hostname=support-desk source_ip=10.60.0.31 api_route=/api/v1/tenants/t-002/tickets outcome=denied
- 2026-11-03T12:05:00.000Z [detection] NX-G-063 Repeated cross-tenant access-denial events (high)
- 2026-11-03T12:05:40.000Z [event] application api_request user_id=dev.patel hostname=support-desk source_ip=10.60.0.31 api_route=/api/v1/tenants/t-003/tickets outcome=denied
- 2026-11-03T12:06:20.000Z [event] application api_request user_id=dev.patel hostname=support-desk source_ip=10.60.0.31 api_route=/api/v1/tenants/t-004/tickets outcome=denied
- 2026-11-03T12:07:00.000Z [event] application api_request user_id=dev.patel hostname=support-desk source_ip=10.60.0.31 api_route=/api/v1/tenants/t-005/tickets outcome=denied
- 2026-11-03T18:07:13.491Z [evidence] alert_bundle sha256=a628f91c5c44e9f1...

## Directly observed (from evidence)
- 2026-11-03T12:05:00.000Z: rule NX-G-063 (Repeated cross-tenant access-denial events) fired on 4 source event(s); entities: user_id=dev.patel, hostname=support-desk, source_ip=10.60.0.31

## Interpretation (analyst assessment, not direct observation)
- The observations are consistent with suspicious application access activity; this is a simulated lab case and the scenario label (held separately from detection input) confirms it was injected deliberately.

## Assessment of scope
- Entities involved: ['dev.patel', 'support-desk']

## Alternative explanations
- Support staff with multi-tenant roles misconfigured.

## Response recommendations
- Follow playbook(s) ['IR-17'].

## Recovery verification
- No containment was exercised for this case.

## Known limitations
- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).
- Findings demonstrate the investigation workflow, not real adversary behaviour.

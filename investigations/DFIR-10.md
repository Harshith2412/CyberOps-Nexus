# DFIR-10: Correlated multi-source enterprise incident

**Verification class:** SIMULATED (synthetic telemetry from scenario `SCN-38`; no real systems or users).

## Executive summary
Scenario `SCN-38` produced 10 source event(s). 8 detection(s) fired (NX-A-001, NX-A-003, NX-A-005, NX-A-008, NX-G-070, NX-H-073, NX-J-091, NX-J-098). Case state: post_incident_review.

## Incident background
Identity anomaly correlated with privilege change (end-to-end demo).

## Investigation hypothesis
The activity represents correlated multi-source enterprise incident rather than legitimate use.

## Evidence inventory
- `EVD-05a11ef372554ebb` alert_bundle sha256 `ffc1ee8d69242558899aa4ab7fbb7bb4dd048660b1edda2e9671aa954bd44da3`

## Collection methodology
Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: NOT all valid.

## Timeline (event time, UTC)
- 2026-11-03T12:26:00.000Z [event] authentication logon user_id=jamal.reed hostname=DC-01 source_ip=203.0.113.130 outcome=failure
- 2026-11-03T12:26:00.000Z [detection] NX-A-001 Repeated failed authentication for a single account (medium)
- 2026-11-03T12:26:10.000Z [event] authentication logon user_id=jamal.reed hostname=DC-01 source_ip=203.0.113.130 outcome=failure
- 2026-11-03T12:26:10.000Z [detection] NX-A-003 Successful authentication following a failure burst (high)
- 2026-11-03T12:26:20.000Z [event] authentication logon user_id=jamal.reed hostname=DC-01 source_ip=203.0.113.130 outcome=failure
- 2026-11-03T12:26:30.000Z [event] authentication logon user_id=jamal.reed hostname=DC-01 source_ip=203.0.113.130 outcome=failure
- 2026-11-03T12:26:40.000Z [event] authentication logon user_id=jamal.reed hostname=DC-01 source_ip=203.0.113.130 outcome=failure
- 2026-11-03T12:26:40.000Z [detection] NX-J-098 Suspicious application activity combined with identity anomalies (high)
- 2026-11-03T12:26:50.000Z [event] authentication logon user_id=jamal.reed hostname=DC-01 source_ip=203.0.113.130 outcome=failure
- 2026-11-03T12:27:30.000Z [event] authentication logon user_id=jamal.reed hostname=DC-01 source_ip=203.0.113.130 outcome=success
- 2026-11-03T12:27:30.000Z [detection] NX-A-008 Authentication from an unfamiliar source (medium)
- 2026-11-03T12:27:30.000Z [detection] NX-J-091 Authentication anomaly followed by privilege modification (critical)
- 2026-11-03T12:36:00.000Z [event] iam group_member_added user_id=jamal.reed hostname=DC-01 outcome=success
- 2026-11-03T12:36:00.000Z [detection] NX-A-005 Unexpected privileged group membership (critical)
- 2026-11-03T12:41:00.000Z [event] application api_request user_id=jamal.reed hostname=hr-portal source_ip=203.0.113.130 api_route=/api/v1/payroll/2026-11 outcome=success
- 2026-11-03T12:41:00.000Z [detection] NX-G-070 Sensitive resource access outside application baseline (medium)
- 2026-11-03T12:42:00.000Z [event] data access user_id=jamal.reed file_path=/srv/hr/salaries/2026.xlsx
- 2026-11-03T12:42:00.000Z [detection] NX-H-073 Unauthorized protected document access (high)
- 2026-11-03T16:32:13.491Z [evidence] alert_bundle sha256=ffc1ee8d69242558...
- 2026-11-03T16:36:13.491Z [response] remove_group_member on jamal.reed -> succeeded

## Directly observed (from evidence)
- 2026-11-03T12:26:00.000Z: rule NX-A-001 (Repeated failed authentication for a single account) fired on 6 source event(s); entities: user_id=jamal.reed, hostname=DC-01, source_ip=203.0.113.130
- 2026-11-03T12:26:10.000Z: rule NX-A-003 (Successful authentication following a failure burst) fired on 6 source event(s); entities: user_id=jamal.reed, hostname=DC-01, source_ip=203.0.113.130
- 2026-11-03T12:26:40.000Z: rule NX-J-098 (Suspicious application activity combined with identity anomalies) fired on 9 source event(s); entities: user_id=jamal.reed, source_ip=203.0.113.130, hostname=hr-portal
- 2026-11-03T12:27:30.000Z: rule NX-A-008 (Authentication from an unfamiliar source) fired on 1 source event(s); entities: user_id=jamal.reed, hostname=DC-01, source_ip=203.0.113.130
- 2026-11-03T12:27:30.000Z: rule NX-J-091 (Authentication anomaly followed by privilege modification) fired on 7 source event(s); entities: user_id=jamal.reed, source_ip=203.0.113.130
- 2026-11-03T12:36:00.000Z: rule NX-A-005 (Unexpected privileged group membership) fired on 1 source event(s); entities: user_id=jamal.reed, hostname=DC-01
- 2026-11-03T12:41:00.000Z: rule NX-G-070 (Sensitive resource access outside application baseline) fired on 1 source event(s); entities: user_id=jamal.reed, hostname=hr-portal, source_ip=203.0.113.130
- 2026-11-03T12:42:00.000Z: rule NX-H-073 (Unauthorized protected document access) fired on 1 source event(s); entities: user_id=jamal.reed

## Interpretation (analyst assessment, not direct observation)
- The observations are consistent with correlated multi-source enterprise incident; this is a simulated lab case and the scenario label (held separately from detection input) confirms it was injected deliberately.

## Assessment of scope
- Entities involved: ['DC-01', 'hr-portal', 'jamal.reed']

## Alternative explanations
- A user who forgot a changed password and eventually types it correctly.
- Admin performing a legitimate grant shortly after logging in from a new device.
- Cross-department projects with shared folders.
- Cross-functional projects.
- Emergency access granted outside the approved-admin list.
- Locked-out user hammering the app.
- New laptop, hotel networks, DHCP churn.
- Users with expired passwords cached on a phone or mapped drive.

## Response recommendations
- Follow playbook(s) ['IR-01', 'IR-02', 'IR-03', 'IR-17', 'IR-18'].

## Recovery verification
- {"at": "2026-11-03T16:48:13.491Z", "by": "system", "detail": {"checks": [{"job_id": "JOB-1b74e59b37b14693", "observed": {"enabled": true, "groups": [], "sessions": []}, "ok": true, "operation": "remove_group_member"}], "method": "independent re-observation"}, "passed": true}

## Known limitations
- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).
- Findings demonstrate the investigation workflow, not real adversary behaviour.

# Incident report INC-AA19EB7785

Verification class: SIMULATED (simulation profile; fictional organisation).

## Executive summary
Critical correlated activity: NX-A-001, NX-A-003, NX-A-005. Severity critical, state `post_incident_review`, disposition `true_positive`. 8 alert(s) from 8 rule(s); 1 response job(s); 1 evidence record(s).

## Risk assessment (advisory)
Score 69.2 (high), policy v1. Missing inputs: [].

- detection_severity: value 1.0 x weight 0.22 -> 22.0 (max alert severity=critical)
- detection_confidence: value 0.85 x weight 0.14 -> 11.9 (max rule confidence (distinct rules))
- asset_criticality: value 1.0 x weight 0.16 -> 16.0 (assets=['DC-01', 'hr-portal'])
- identity_privilege: value 0.3 x weight 0.1 -> 3.0 (identities=['jamal.reed'])
- network_exposure: value 0.3 x weight 0.06 -> 1.8 (asset exposure)
- threat_intelligence: value 0.0 x weight 0.1 -> 0.0 (active indicators=[])
- vulnerability_exposure: value 0.0 x weight 0.07 -> 0.0 (max open CVSS on involved assets (does not imply exploitation))
- correlation_strength: value 1.0 x weight 0.1 -> 10.0 (distinct rules=8 (duplicates ignored))
- business_impact: value 0.9 x weight 0.05 -> 4.5 (departments=['Human Resources', 'Information Technology', 'Security Operations'])

## Detections
- 2026-11-03T12:26:00.000Z `NX-A-001` Repeated failed authentication for a single account [medium] events=6 dupes merged=1
- 2026-11-03T12:26:10.000Z `NX-A-003` Successful authentication following a failure burst [high] events=6 dupes merged=0
- 2026-11-03T12:26:40.000Z `NX-J-098` Suspicious application activity combined with identity anomalies [high] events=9 dupes merged=0
- 2026-11-03T12:27:30.000Z `NX-A-008` Authentication from an unfamiliar source [medium] events=1 dupes merged=0
- 2026-11-03T12:27:30.000Z `NX-J-091` Authentication anomaly followed by privilege modification [critical] events=7 dupes merged=0
- 2026-11-03T12:36:00.000Z `NX-A-005` Unexpected privileged group membership [critical] events=1 dupes merged=0
- 2026-11-03T12:41:00.000Z `NX-G-070` Sensitive resource access outside application baseline [medium] events=1 dupes merged=0
- 2026-11-03T12:42:00.000Z `NX-H-073` Unauthorized protected document access [high] events=1 dupes merged=0

## Correlation
- max severity critical
- contains multi-source correlation detection
- 8 distinct rules across categories A,G,H,J

## Response actions
- `JOB-f4952c755a634c72` remove_group_member on `jamal.reed` -> **succeeded**; requested by inv.alex, approved by appr.sam; verification: True

## Evidence
- `EVD-4120712141bb4ee0` alert_bundle sha256 `2f155396a4c6fd36e50279c3691b5f78177420ab23b8d70c337bc9c7e25a6477` (verified_at_collection)

## Recovery verification
{'at': '2026-11-03T16:20:13.491Z', 'by': 'system', 'detail': {'checks': [{'job_id': 'JOB-f4952c755a634c72', 'observed': {'enabled': True, 'groups': [], 'sessions': []}, 'ok': True, 'operation': 'remove_group_member'}], 'method': 'independent re-observation'}, 'passed': True}

## Post-incident recommendations (proposed)
- [identity] Enforce phishing-resistant MFA and smart lockout for affected identities; review sign-in policy. (status: proposed)
- [application] Review API authorization checks and rate limits on the affected routes. (status: proposed)
- [data] Review data-access entitlements and DLP coverage for the accessed datasets. (status: proposed)
- [correlation] Add the observed multi-stage pattern to tabletop exercises and verify playbook coverage. (status: proposed)

## Timeline
- 2026-11-03T16:00:13.491Z system created {'alerts': 8, 'group_id': 'grp-b6e16e8e0d46e783'}
- 2026-11-03T16:02:13.491Z ana.riley transition {'from': 'new_alert', 'note': None, 'to': 'triage'}
- 2026-11-03T16:02:13.491Z system assigned {'owner': 'inv.alex'}
- 2026-11-03T16:02:13.491Z system task {'assignee': 'inv.alex', 'created_at': '2026-11-03T16:02:13.491Z', 'status': 'open', 'task_id': 'tsk-775f55ebd30dcadd', 'title': 'Validate alerts NX-A-001, NX-A-003, NX-A-005'}
- 2026-11-03T16:02:13.491Z system task {'assignee': 'inv.alex', 'created_at': '2026-11-03T16:02:13.491Z', 'status': 'open', 'task_id': 'tsk-fd8daa8fb1a6270e', 'title': 'Collect and hash evidence (SOAR-19)'}
- 2026-11-03T16:02:13.491Z system task {'assignee': 'inv.alex', 'created_at': '2026-11-03T16:02:13.491Z', 'status': 'open', 'task_id': 'tsk-53c40706641a9e86', 'title': 'Decide containment option per playbook'}
- 2026-11-03T16:04:13.491Z inv.alex transition {'from': 'triage', 'note': None, 'to': 'investigation'}
- 2026-11-03T16:04:13.491Z inv.alex evidence {'evidence_id': 'EVD-4120712141bb4ee0'}
- 2026-11-03T16:06:13.491Z inv.alex transition {'from': 'investigation', 'note': 'confirmed by investigator', 'to': 'incident_declared'}
- 2026-11-03T16:06:13.491Z system severity_reassessed {'band': 'high', 'score': 69.2}
- 2026-11-03T16:08:13.491Z inv.alex transition {'from': 'incident_declared', 'note': None, 'to': 'containment_requested'}
- 2026-11-03T16:12:13.491Z appr.sam transition {'from': 'containment_requested', 'note': None, 'to': 'approval'}
- 2026-11-03T16:16:13.491Z op.jordan transition {'from': 'approval', 'note': None, 'to': 'containment_executed'}
- 2026-11-03T16:18:13.491Z op.jordan transition {'from': 'containment_executed', 'note': 'root cause removed in simulation', 'to': 'remediation'}
- 2026-11-03T16:20:13.491Z op.jordan transition {'from': 'remediation', 'note': None, 'to': 'recovery'}
- 2026-11-03T16:20:13.491Z system verification {'at': '2026-11-03T16:20:13.491Z', 'by': 'system', 'detail': {'checks': [{'job_id': 'JOB-f4952c755a634c72', 'observed': {'enabled': True, 'groups': [], 'sessions': []}, 'ok': True, 'operation': 'remove_group_member'}], 'method': 'independent re-observation'}, 'passed': True}
- 2026-11-03T16:22:13.491Z inv.alex transition {'from': 'recovery', 'note': None, 'to': 'independent_verification'}
- 2026-11-03T16:24:13.491Z inv.alex transition {'from': 'independent_verification', 'note': 'contained, recovered and independently verified', 'to': 'closure'}
- 2026-11-03T16:24:13.491Z system recommendations {'count': 4}
- 2026-11-03T16:26:13.491Z inv.alex transition {'from': 'closure', 'note': None, 'to': 'post_incident_review'}

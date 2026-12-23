# Incident report INC-1E8CB26F6C

Verification class: SIMULATED (simulation profile; fictional organisation).

## Executive summary
High correlated activity: NX-D-035. Severity high, state `escalated`, disposition `None`. 2 alert(s) from 1 rule(s); 1 response job(s); 1 evidence record(s).

## Risk assessment (advisory)
Score 53.7 (medium), policy v1. Missing inputs: ['asset_criticality', 'network_exposure', 'vulnerability_exposure'].

- detection_severity: value 0.75 x weight 0.22 -> 16.5 (max alert severity=high)
- detection_confidence: value 0.8 x weight 0.14 -> 11.2 (max rule confidence (distinct rules))
- asset_criticality: value 0.5 x weight 0.16 -> 8.0 (assets=[])
- identity_privilege: value 0.6 x weight 0.1 -> 6.0 (identities=['billing-bot'])
- network_exposure: value 0.5 x weight 0.06 -> 3.0 (asset exposure)
- threat_intelligence: value 0.0 x weight 0.1 -> 0.0 (active indicators=[])
- vulnerability_exposure: value 0.5 x weight 0.07 -> 3.5 (max open CVSS on involved assets (does not imply exploitation))
- correlation_strength: value 0.25 x weight 0.1 -> 2.5 (distinct rules=1 (duplicates ignored))
- business_impact: value 0.6 x weight 0.05 -> 3.0 (departments=['Engineering'])

## Detections
- 2026-11-03T10:48:00.000Z `NX-D-035` Unexpected use of a dormant access key [high] events=1 dupes merged=0
- 2026-11-03T12:54:00.000Z `NX-D-035` Unexpected use of a dormant access key [high] events=1 dupes merged=0

## Correlation
- max severity high

## Response actions
- `JOB-3fd4570d452d4e2a` deactivate_access_key on `AKIAEXAMPLEDORMANT02` -> **rolled_back**; requested by inv.alex, approved by appr.sam; verification: False
  - rollback: {'attempted': True, 'consistent': True, 'restored_state': {'status': 'Active'}}

## Evidence
- `EVD-9bc628225cab4d85` alert_bundle sha256 `d54648266ed7b7c1d446e95e1786ce14a31cc3d945d4d8068dd3ea9243bd63a4` (verified_at_collection)

## Recovery verification
None

## Post-incident recommendations (proposed)
- [cloud_iam] Apply least-privilege review to affected principals; rotate or remove long-lived access keys. (status: proposed)
- [runbook] Update runbook for deactivate_access_key: verification failed (rolled_back). (status: proposed)

## Timeline
- 2026-11-03T16:00:13.491Z system created {'alerts': 2, 'group_id': 'grp-a159a42f0c780c3b'}
- 2026-11-03T16:28:13.491Z ana.riley transition {'from': 'new_alert', 'note': None, 'to': 'triage'}
- 2026-11-03T16:28:13.491Z system assigned {'owner': 'inv.alex'}
- 2026-11-03T16:28:13.491Z system task {'assignee': 'inv.alex', 'created_at': '2026-11-03T16:28:13.491Z', 'status': 'open', 'task_id': 'tsk-e5bbc38ef12b7a78', 'title': 'Validate alerts NX-D-035'}
- 2026-11-03T16:28:13.491Z system task {'assignee': 'inv.alex', 'created_at': '2026-11-03T16:28:13.491Z', 'status': 'open', 'task_id': 'tsk-afc85496efbd5eb5', 'title': 'Collect and hash evidence (SOAR-19)'}
- 2026-11-03T16:28:13.491Z system task {'assignee': 'inv.alex', 'created_at': '2026-11-03T16:28:13.491Z', 'status': 'open', 'task_id': 'tsk-9167c125bec6a9b2', 'title': 'Decide containment option per playbook'}
- 2026-11-03T16:30:13.491Z inv.alex transition {'from': 'triage', 'note': None, 'to': 'investigation'}
- 2026-11-03T16:30:13.491Z inv.alex evidence {'evidence_id': 'EVD-9bc628225cab4d85'}
- 2026-11-03T16:32:13.491Z inv.alex transition {'from': 'investigation', 'note': 'confirmed by investigator', 'to': 'incident_declared'}
- 2026-11-03T16:32:13.491Z system severity_reassessed {'band': 'medium', 'score': 53.7}
- 2026-11-03T16:34:13.491Z inv.alex transition {'from': 'incident_declared', 'note': None, 'to': 'containment_requested'}
- 2026-11-03T16:38:13.491Z appr.sam transition {'from': 'containment_requested', 'note': None, 'to': 'approval'}
- 2026-11-03T16:40:13.491Z system transition {'from': 'approval', 'note': "automated response ['JOB-3fd4570d452d4e2a'] failed verification", 'to': 'escalated'}
- 2026-11-03T16:40:13.491Z system recommendations {'count': 2}

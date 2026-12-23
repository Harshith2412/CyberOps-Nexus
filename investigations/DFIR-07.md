# DFIR-07: Unauthorized cloud configuration modification

**Verification class:** SIMULATED (synthetic telemetry from scenario `SCN-25`; no real systems or users).

## Executive summary
Scenario `SCN-25` produced 1 source event(s). 1 detection(s) fired (NX-E-041). Case state: new_alert.

## Incident background
Simulated cloud resource public exposure.

## Investigation hypothesis
The activity represents unauthorized cloud configuration modification rather than legitimate use.

## Evidence inventory
- `EVD-c29c659fb7474f3c` alert_bundle sha256 `fefd20215141c677624a21a943c48384ff512a3e786daba3789e2460cbfeb17d`

## Collection methodology
Source events and alerts exported from the Nexus event store by SOAR-19, written once to the evidence store, hashed with SHA-256 and recorded in chain of custody. Hashes re-verified for this report: all valid.

## Timeline (event time, UTC)
- 2026-11-03T10:55:00.000Z [event] cloud api_call user_id=elif.kaya hostname=s3://nwm-finance-reports source_ip=10.60.0.32 cloud_action=PutBucketAcl outcome=success
- 2026-11-03T10:55:00.000Z [detection] NX-E-041 Unexpected public storage configuration (critical)
- 2026-11-03T18:07:13.491Z [evidence] alert_bundle sha256=fefd20215141c677...

## Directly observed (from evidence)
- 2026-11-03T10:55:00.000Z: rule NX-E-041 (Unexpected public storage configuration) fired on 1 source event(s); entities: user_id=elif.kaya, hostname=s3://nwm-finance-reports, source_ip=10.60.0.32, resource_id=s3://nwm-finance-reports

## Interpretation (analyst assessment, not direct observation)
- The observations are consistent with unauthorized cloud configuration modification; this is a simulated lab case and the scenario label (held separately from detection input) confirms it was injected deliberately.

## Assessment of scope
- Entities involved: ['elif.kaya', 's3://nwm-finance-reports']

## Alternative explanations
- Intentional static-site buckets (excluded by resource).

## Response recommendations
- Follow playbook(s) ['IR-13'].

## Recovery verification
- No containment was exercised for this case.

## Known limitations
- Synthetic telemetry; no memory/disk images were analyzed (Volatility/Sleuth Kit not available: BLOCKED).
- Findings demonstrate the investigation workflow, not real adversary behaviour.

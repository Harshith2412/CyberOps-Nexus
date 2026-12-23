# Correlation engine

Two layers:
1. **Rule-level correlation** (stateful, in the detection engine): category J sequence/threshold rules over re-injected
   detection events, keyed by identity, host, asset or workload.
2. **Incident grouping** (`backend/correlation/engine.py`): union-find over alerts sharing a *linking entity* within
   a 4-hour window.

## Linking entities
Chosen per rule category so infrastructure hubs do not glue unrelated alerts: identity alerts (A, D, G, H) link by
`user_id` (never by the domain controller that logged the logon); host-centric alerts (B, C, F, I, J) also link by
`hostname/asset_id/workload_id`; cloud alerts by `resource_id`; network/app alerts by `source_ip`; plus the rule's own
group key. Configurable `ignore_entities` removes shared values (NAT, scanners).

## Time, ordering and duplicates
- Events are processed in arrival order; per-rule buffers are kept sorted by event time (bisect insertion), so
  out-of-order delivery within the allowed lateness (600 s) is handled. Older events are rejected for stateful rules
  and counted (`late_rejected`).
- Windows are evaluated on event time, never wall time. Sequence matches must lie within the window and are ordered.
- Duplicates: identical raw records are dropped at ingestion (fingerprint); repeated matches within a suppression
  window merge into the existing alert; group confidence uses **distinct rules**: `1 − Π(1 − c_rule)`.
- Missing telemetry: groups involving assets with degraded monitoring or telemetry-gap detections have confidence ×0.8.

## Incident candidates
A group becomes an incident candidate if max severity ≥ high, it contains a J alert, or ≥3 distinct rules fired.

## Measured behaviour (RESULTS.md)
Correlation recall 100% on both datasets; correlation precision 100% (dev) / 75% (held-out). Grouping accuracy
(scenario alerts in exactly one pure group) 61.9% (dev) / 31.7% (held-out); the failures are scenarios that reuse the
same users/hosts within 4 hours. Mitigations considered: shorter window per category, requiring two shared entities
for identity-only links. Not applied, to avoid tuning to the simulator.

Tests: `tests/correlation/test_engine_and_correlation.py` (windows, ordering, lateness, duplicates, grouping,
confidence, suppression, absence).

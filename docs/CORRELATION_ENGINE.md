# Correlation engine

Two layers:
1. **Rule-level correlation** (stateful, in the detection engine): category J sequence/threshold rules over re-injected
   detection events, keyed by identity, host, asset or workload.
2. **Incident grouping** (`backend/correlation/engine.py`): union-find over alerts sharing a *linking entity* within
   a bounded 30-minute episode window.

## Linking entities
Chosen per rule category so infrastructure hubs do not glue unrelated alerts: identity alerts (A, D, G, H) link by
`user_id` (never by the domain controller that logged the logon); host-centric alerts (B, C, F, I, J) also link by
`hostname/asset_id/workload_id`; cloud alerts by `resource_id`; network/app alerts by `source_ip`; plus the rule's own
rule-specific group key. Multi-valued linking entities are skipped; explicit shared source evidence can link alerts. Configurable `ignore_entities` removes shared values (NAT, scanners).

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

## Measured behaviour

See [PORTFOLIO_AUDIT.md](PORTFOLIO_AUDIT.md) for the baseline and revised regression comparison.
The 30-minute grouping window was selected on development data. Rule-level detection recall and
precision remain unchanged; grouping improvement is measured separately.

Tests: `tests/correlation/test_engine_and_correlation.py` and
`tests/correlation/test_correlation.py` (bounded episode, multi-user linkage, shared evidence).

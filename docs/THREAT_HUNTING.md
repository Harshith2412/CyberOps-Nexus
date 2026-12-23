# Threat hunting

Methodology: hypothesis → data sources → query → expected baseline → interpretation → follow-up. Hunts are
version-controlled YAML (`hunting/queries/hunts.yaml`, each with `version`) using the same DSL as detection, run over
the normalized event store by `backend/hunting/engine.py` (grouping, distinct counts, minimum thresholds), and exposed
at `POST /api/v1/hunts/{id}/run`.

30 hunts: identity 5, endpoint 5, network 5, cloud 5, Kubernetes 3, application 3, multi-source 4 (multi-source hunts
run over re-injected detection events). All 30 were executed on the dev event store; results in
`evaluation/results/hunts.json`.

OpenSearch: each hunt is translated to Query DSL (`hunting/opensearch/*.json`); conditions needing inventory, baselines
or intel are flagged as `post_filter_in_nexus`. Translations were **not executed** against a cluster (NOT_RUN).

Full catalog with hypotheses, logic, sample execution and follow-ups: [hunting/HUNT_CATALOG.md](hunting/HUNT_CATALOG.md).

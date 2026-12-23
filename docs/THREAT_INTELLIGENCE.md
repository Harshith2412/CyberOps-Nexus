# Threat intelligence

`backend/intelligence/service.py`.
- Indicator types: ip, domain, url, sha256, md5 — normalised and validated (invalid values rejected).
- Fields: confidence 0–100, sources (provenance), first/last seen, expiry, tags, ATT&CK, relationships, campaign,
  conflict history, revocation.
- Deduplication by `type:value`. Conflicting assessments from *different* sources are averaged and recorded (one
  aggressive feed cannot single-handedly push an indicator to containment level); updates from the same source replace.
- Importers: MISP event JSON (threat level → base confidence) and STIX 2.1 bundles (OpenCTI export format, equality
  patterns). CONTRACT_TESTED with synthetic feeds; no live MISP/OpenCTI.
- Staleness: `active(now)` excludes expired/revoked indicators; `purge_stale` deletes them.

## Containment gate
`may_authorize_containment` requires an **active** indicator with confidence ≥ 80. The response engine applies it to
any indicator-based justification. Demonstrated: low-confidence (30) and expired (95, expired) indicators are rejected;
sandbox-derived indicators enter at confidence 40 and therefore cannot justify containment until reviewed.

## Enrichment (SOAR-01/02)
Asset, identities, indicator matches with freshness in hours, open vulnerability findings, and a risk score, with the
list of sources consulted. All test indicators use RFC 5737 documentation addresses and `.example` domains. Nothing
referenced by a feed is ever fetched or executed.

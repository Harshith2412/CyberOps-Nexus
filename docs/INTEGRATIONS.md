# Integrations

Generated from `integrations/manifest.yaml`. Classes: LIVE_LOCAL, LIVE_CLOUD, SIMULATED, CONTRACT_TESTED, NOT_RUN, BLOCKED, FAILED (definitions in README).

No integration is LIVE_CLOUD: no cloud account was used. Versions are intentionally unpinned for external tools because upstream release data could not be verified from this environment; pin them during deployment.

| Tool | Module | Class | License (verify upstream) | Interface | Verification performed | Known limitations |
|---|---|---|---|---|---|---|
| Nexus ingestion/detection/correlation (original) | core | **LIVE_LOCAL** | project license | Python + REST /api/v1 | pytest suite + evaluation runs executed locally | single process; no horizontal scaling tested |
| SQLite (PostgreSQL-compatible schema) | database | **LIVE_LOCAL** | public domain | sqlite3 | tests incl. restart persistence and backup/restore exercise | PostgreSQL itself not run |
| PostgreSQL | database | **BLOCKED** | PostgreSQL License | SQL | requires a PostgreSQL server; no container runtime | schema is plain SQL but untested on PostgreSQL |
| YARA (yara-python 4.5.4) | detection | **LIVE_LOCAL** | BSD-3-Clause | yara.compile/match | detections/yara/nexus_lab.yar compiled and matched against benign fixtures in tests | benign training markers only |
| pySigma | detection | **LIVE_LOCAL** | LGPL-2.1 | SigmaRule.from_yaml | scripts/export_sigma.py parses every exported rule with pySigma | backend conversion to SIEM queries not run; only portable subset exported |
| Wazuh | siem_xdr | **CONTRACT_TESTED** | GPL-2.0 | alerts.json / REST API | parse_wazuh tested on alerts.json-shaped fixtures; simulator emits syscheck alerts | live manager/agents BLOCKED (no container runtime) |
| OpenSearch | siem_xdr | **NOT_RUN** | Apache-2.0 | REST _search | hunts translated to Query DSL (hunting/opensearch/*.json); never executed against a cluster | translation untested against a live cluster |
| Fluent Bit | log_processing | **NOT_RUN** | Apache-2.0 | HTTP/forward output | config in infrastructure/compose; not executed | BLOCKED by missing container runtime |
| Vector | log_processing | **NOT_RUN** | MPL-2.0 | sinks | documented only | not executed |
| Apache Kafka | streaming | **BLOCKED** | Apache-2.0 | producer/consumer | no broker available; Nexus processes an in-process stream with the same ordering/dedup semantics | consumer offsets/retries untested against Kafka |
| osquery | endpoint | **CONTRACT_TESTED** | Apache-2.0 / GPL-2.0 | results log | parse_osquery fixture tests | no live osqueryd |
| Suricata | network | **CONTRACT_TESTED** | GPL-2.0 | eve.json | parse_suricata fixture tests | no live sensor |
| Zeek | network | **SIMULATED** | BSD-3-Clause | JSON logs | simulator emits Zeek-shaped JSON processed by parse_zeek_* | no live sensor |
| Falco | cloud_runtime | **CONTRACT_TESTED** | Apache-2.0 | JSON output | parse_falco fixture tests | no cluster |
| Tetragon | cloud_runtime | **SIMULATED** | Apache-2.0 | JSON export | simulator emits Tetragon-shaped events | no cluster |
| AWS CloudTrail (format) | cloud | **SIMULATED** | n/a | CloudTrail records | simulated records only; no AWS account used (not LIVE_CLOUD) | no real AWS deployment |
| Kubernetes audit (format) | kubernetes | **SIMULATED** | Apache-2.0 | audit.k8s.io/v1 | simulated audit events | no cluster |
| MISP | threat_intel | **CONTRACT_TESTED** | AGPL-3.0 | event JSON export / REST | import_misp_event on synthetic event JSON | no live MISP instance |
| OpenCTI (STIX 2.1) | threat_intel | **CONTRACT_TESTED** | Apache-2.0 | STIX bundle export / GraphQL | import_stix_bundle on synthetic bundle | only equality patterns parsed |
| Velociraptor | hunting | **BLOCKED** | AGPL-3.0 | gRPC API | not installed | endpoint collection simulated via event-store export |
| Hayabusa | hunting | **BLOCKED** | verify upstream | CLI CSV/JSONL | not installed; no EVTX files | - |
| Volatility 3 | forensics | **CONTRACT_TESTED** | Volatility Software License | CLI -r json | parse_vol3_pslist on a hand-written fixture in vol3 JSON-renderer shape | no memory image analysed; live verification outstanding |
| Sleuth Kit / Autopsy | forensics | **CONTRACT_TESTED** | IPL/CPL (TSK), Apache-2.0 (Autopsy) | fls -m bodyfile | parse_bodyfile on fixture | no disk image analysed |
| Plaso / Timesketch | forensics | **CONTRACT_TESTED** | Apache-2.0 | psort json_line | parse_plaso_jsonl on fixture; Nexus builds its own unified timelines | Timesketch not deployed |
| CAPE Sandbox | malware | **CONTRACT_TESTED** | verify upstream | report.json | parse_cape_report on report-format fixture; dynamic analysis disabled | no detonation performed; no live malware obtained |
| Ghidra | malware | **BLOCKED** | Apache-2.0 | headless analyzer | not installed (JDK/Ghidra unavailable) | - |
| Shuffle | soar | **NOT_RUN** | AGPL-3.0 | webhooks | Nexus implements its own SOAR engine; Shuffle webhook adapter not executed | - |
| DFIR-IRIS | case_management | **NOT_RUN** | LGPL-3.0 | REST | Nexus has its own incident service; IRIS sync not executed | - |
| Atomic Red Team | adversary_simulation | **BLOCKED** | MIT | Invoke-AtomicTest | no Windows/PowerShell host; scenarios replaced by synthetic telemetry | - |
| MITRE Caldera | adversary_simulation | **BLOCKED** | Apache-2.0 | REST | not deployed | - |
| Cowrie | honeypot | **SIMULATED** | BSD-3-Clause | JSON log | simulator emits Cowrie-shaped JSON | no live honeypot |
| OpenCanary | honeypot | **NOT_RUN** | BSD-3-Clause | JSON log | no parser yet | - |
| Greenbone/OpenVAS | vulnerability | **CONTRACT_TESTED** | GPL | XML report | import_greenbone_xml on synthetic report; XXE rejected | no scanner run (no active scanning performed) |
| Nuclei | vulnerability | **CONTRACT_TESTED** | MIT | JSONL output | import_nuclei_jsonl on synthetic findings | no scans executed |
| Wireshark / Arkime | network_investigation | **BLOCKED** | GPL-2.0 / Apache-2.0 | pcap/sessions API | no packet capture in sandbox | - |
| Prometheus exposition | metrics | **LIVE_LOCAL** | Apache-2.0 | /api/v1/metrics/prometheus text format | endpoint exercised in API tests (format only) | Prometheus server and Grafana not run (BLOCKED) |
| Grafana | metrics | **NOT_RUN** | AGPL-3.0 | provisioning | dashboard JSON provided only | - |
| Keycloak | identity | **BLOCKED** | Apache-2.0 | OIDC | no server; live profiles fail closed without OIDC configuration | JWT validation path not implemented beyond fail-closed guard |

## Per-integration details common to all adapters

- **Input schema**: native tool output (see `backend/ingestion/parsers.py` docstrings). **Output**: NCSE v1.0 events (`backend/normalization/schema.py`).
- **Failure handling**: parser errors, invalid timestamps and schema violations are dead-lettered with a reason; sink failures are retried (bounded) then dead-lettered; nothing returns a hard-coded success.
- **Authentication / permissions for live deployment**: read-only log access for collectors; Nexus ingest token with role `ingest` only (cannot read or modify anything else).
- **Procedure for live validation**: run `make soc-up` on a host with Podman/Docker, point the tool's output at the Nexus ingest endpoint, replay the fixtures in `integrations/fixtures`, compare the normalized output with the contract tests, then change the manifest class to LIVE_LOCAL only after the comparison passes.

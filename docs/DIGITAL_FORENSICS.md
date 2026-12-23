# Digital forensics

**This is a lab implementation of evidence-handling practice, not a legally certified forensic process.**

## Evidence service
Each record: evidence_id, incident_id, asset_id, evidence_type (allowlist), collection_method, collection_timestamp
(UTC), collector_identity, source_reference, file_size, sha256, storage_location, verification_class,
retention_policy, chain_of_custody, integrity_verification_status.
- Server-generated filenames (no path input), files written with `O_EXCL` and set read-only (0440).
- Every access, verification, transfer, analysis copy and export appends to the custody table.
- Verification re-hashes the file; mismatch or deletion → `MISMATCH`, an `evidence_integrity_failed` event, and
  NX-I-085. Export refuses tampered items and includes a SHA-256 manifest.
- Read roles: investigator, admin, auditor. Collect: investigator, admin, system. No API can modify or delete evidence.

## Tooling status
| Capability | Implementation | Class |
|---|---|---|
| Endpoint collection | event-store export (SOAR-19) | SIMULATED; Velociraptor BLOCKED |
| Windows event-log analysis | Nexus parsers | Hayabusa BLOCKED |
| Memory | `parse_vol3_pslist` + parent/child & orphan analysis on a **hand-written fixture** | CONTRACT_TESTED; no memory image analysed |
| Disk | `parse_bodyfile` (fls -m) incl. deleted entries | CONTRACT_TESTED; no disk image |
| Timelines | `build_timeline` (events, detections, responses, evidence; event vs ingestion vs collection time) + Plaso jsonl parser | LIVE_LOCAL / CONTRACT_TESTED |
| Malware | safe-sample registry, metadata, YARA (live), CAPE report ingestion (fixture), detonation disabled | YARA LIVE_LOCAL; CAPE/Ghidra BLOCKED |

No live malware was obtained or executed. Sample registration requires `declared_benign=True`.

## Investigations
`investigations/DFIR-01..10.{md,json}` are generated from scenario telemetry and platform state. Each separates
**Directly observed** (rule firings, entities, hashes) from **Interpretation**, lists alternative explanations
(from rule false-positive metadata), evidence hashes re-verified at report time, timeline, recovery verification and
limitations.

# Architecture

CyberOps Nexus is a single-process Python platform (Simulation / Local Core profiles) whose components are separated
by explicit module boundaries so each can later be split into services connected by Kafka. Every component below is
original code in `backend/`; external tools are integrated through parsers/adapters listed in
[INTEGRATIONS.md](INTEGRATIONS.md) with their real verification class.

| Boundary | Module | Responsibility | Trust notes |
|---|---|---|---|
| Telemetry ingestion | `backend/ingestion/` | parse native formats, redact, fingerprint/dedup, validate, DLQ, rate-limit, retry | all input untrusted |
| Normalization | `backend/normalization/schema.py` | NCSE v1.0 schema + validation | — |
| Context | `backend/context.py` | inventory, identities, reference lists, baselines, enrichment | inventory is trusted config |
| Detection | `backend/detection/` | rule DSL, stateful engine, lifecycle, rule tests | rules are admin-controlled |
| Correlation | `backend/correlation/` | alert grouping into incident candidates | — |
| Risk | `backend/risk/` | weighted, explainable, versioned scoring | advisory only |
| Threat intelligence | `backend/intelligence/` | indicators, MISP/STIX import, expiry, containment gate | feeds untrusted |
| Vulnerabilities | `backend/vulnerabilities/` | Nuclei/Greenbone import, exceptions, closure | XML parsed with defusedxml |
| Hunting | `backend/hunting/` | saved hunts, execution, OpenSearch translation | read-only |
| Incidents | `backend/incidents/` | state machine, closure gates, timeline, optimistic locking | role-gated |
| Response / SOAR | `backend/response/` | allowlisted operations, approvals, verification, rollback, 22 workflows | highest-risk boundary |
| Evidence | `backend/evidence/` | write-once storage, SHA-256, custody, export | role-gated |
| Forensics | `backend/forensics/` | tool-output parsers, timelines, safe sample analysis | samples never executed |
| Persistence | `backend/storage/db.py` | migrations, transactions, backup/restore | parameterised SQL only |
| API | `backend/api/app.py` | REST, authn/z, audit, rate limit, errors | internet-facing in live profiles |
| Reporting | `backend/reporting/` | incident reports from platform state | — |

New telemetry sources need only a parser in `PARSERS`; new rules are YAML; new response operations are one
`Operation` entry plus apply/observe/restore logic in an adapter — no other component changes.

## 1. Overall architecture
```mermaid
flowchart TB
  subgraph Sources
    E[Endpoints: Windows Security, Sysmon, osquery, Wazuh]
    N[Network: Zeek, Suricata, firewall, VPN, honeypot]
    C[Cloud: CloudTrail]
    K[Kubernetes: audit, Falco, Tetragon]
    A[Applications / API gateway]
    I[Threat intel: MISP, STIX] 
    V[Vuln scans: Nuclei, Greenbone]
  end
  Sources --> ING[Ingestion pipeline] --> NORM[NCSE normalization + enrichment]
  NORM --> DET[Detection engine] --> COR[Correlation engine] --> RISK[Risk engine]
  DET -- re-injected detection events --> DET
  I --> TI[Intel service] --> DET
  V --> VS[Vuln service] --> RISK
  RISK --> INC[Incident service] --> SOAR[Response engine + workflows]
  SOAR --> APR[Approval & policy] --> ADP[Adapters / simulated environment] --> VER[Independent verification]
  INC --> EVD[Evidence service] --> RPT[Reports]
  NORM --> HUNT[Hunting]
  INC & DET & EVD & SOAR --> API[REST API /api/v1] --> UI[SOC dashboard]
```

## 2. Event ingestion pipeline
```mermaid
flowchart LR
  ENV["Envelope {source, raw}"] --> SRC{known source?}
  SRC -- no --> DLQ[(Dead-letter JSONL)]
  SRC -- yes --> RL{rate limit} -- exceeded --> DLQ
  RL --> RED[Redact secrets] --> FP[Fingerprint sha256 source+raw] --> DUP{seen?} -- yes --> DROP[count duplicate]
  DUP -- no --> PARSE[Source parser] -- error --> DLQ
  PARSE --> TS[Timestamp → UTC] -- invalid --> DLQ
  TS --> ENR[Asset/identity/zone enrichment] --> VAL{schema valid?} -- no --> DLQ
  VAL -- yes --> SINK[Sink with bounded retries] -- exhausted --> DLQ
  SINK --> STORE[(Event store)] --> ENGINE[Detection engine]
```

## 3. Detection and correlation
```mermaid
flowchart TB
  EV[Normalized event] --> IDX[Rule index by event_category]
  IDX --> S[single] & T[threshold / distinct] & Q[sequence] & AB[absence]
  T & Q --> WIN[(Per-rule per-entity sorted windows; watermark + allowed lateness)]
  S & T & Q & AB --> SUP{analyst suppression?} --> DED{open alert same rule+key within suppression window?}
  DED -- yes --> MERGE[merge: count++, add event ids]
  DED -- no --> ALERT[new alert]
  ALERT --> DETEV[detection event] --> J[Category J rules] --> ALERT
  ALERT --> GRP[Correlation: union-find over linking entities within 4h] --> CAND{incident candidate?}
```

## 4. Alert enrichment
```mermaid
sequenceDiagram
  participant S as SOAR-01
  participant Ctx as Inventory/Identity
  participant TI as Intel service
  participant VS as Vuln service
  participant R as Risk engine
  S->>Ctx: assets, owners, criticality, identities
  S->>TI: lookup source/destination IPs (freshness, confidence)
  S->>VS: open findings for involved assets
  S->>R: score(alert) with decision trace
  S-->>S: record enrichment sources + timestamp
```

## 5. Incident management
```mermaid
stateDiagram-v2
  [*] --> new_alert
  new_alert --> triage
  triage --> investigation
  triage --> closure: FP with evidence + note
  investigation --> incident_declared
  investigation --> closure
  incident_declared --> containment_requested
  incident_declared --> remediation
  containment_requested --> approval
  approval --> containment_executed
  containment_executed --> remediation
  remediation --> recovery
  recovery --> independent_verification
  independent_verification --> closure: evidence + verification passed
  independent_verification --> remediation
  incident_declared --> escalated
  containment_requested --> escalated
  approval --> escalated
  containment_executed --> escalated
  remediation --> escalated
  recovery --> escalated
  escalated --> remediation
  escalated --> closure: admin + justification
  closure --> post_incident_review
```

## 6. Automated response
```mermaid
flowchart LR
  REQ[request: allowlisted op, validated target/params, justification] --> SCOPE{in environment scope?} -- no --> REJ[reject + audit]
  SCOPE --> DRY[dry-run: current state, intended change, impact, reversibility]
  DRY --> PEND[pending_approval] --> APPR[independent approval, TTL 30 min]
  APPR --> LOCK{per-target lock free?} --> EXEC[apply with bounded retries; timeouts not retried]
  EXEC --> OBS[independent observe] --> POST{postcondition holds?}
  POST -- yes --> OK[succeeded]
  POST -- no, reversible --> RB[restore snapshot] --> RBOK{consistent?} -- yes --> RBK[rolled_back] 
  RBOK -- no --> ESC[escalated]
  POST -- no, irreversible --> ESC
```

## 7. Approval workflow
```mermaid
sequenceDiagram
  participant Inv as Investigator (requester)
  participant RE as Response engine
  participant Ap as Approver
  participant Op as Operator
  Inv->>RE: POST /approvals (idempotency key)
  RE-->>Inv: job + dry run (pending_approval)
  Ap->>RE: approve (must differ from requester)
  RE-->>Ap: approved, expires_at
  Op->>RE: execute
  RE->>RE: check approval valid, independent, unexpired
  RE-->>Op: succeeded / rolled_back / escalated
  Note over RE: refused executions emit response_unapproved_attempt → rule NX-I-088
```

## 8. Evidence management
```mermaid
flowchart LR
  COL[collect bytes] --> HASH[SHA-256] --> WO[write-once file, mode 0440, server-generated name]
  WO --> REC[(evidence record + custody: collected)]
  REC --> ACC[get: role check → custody accessed]
  REC --> VER[verify: re-hash → mismatch emits evidence_integrity_failed → NX-I-085]
  REC --> COPY[read-only analysis copy]
  REC --> EXP[export zip + manifest after verify]
```

## 9. Digital forensic investigation
```mermaid
flowchart TB
  SCN[Incident / scenario] --> COLL[SOAR-19 evidence bundle]
  COLL --> TL[Unified timeline: events, detections, responses, evidence]
  FIX[Tool outputs: Volatility JSON, fls bodyfile, Plaso jsonl, CAPE report] --> PARSE[Contract parsers] --> TL
  TL --> OBS[Directly observed findings] & INT[Interpretation, alternatives]
  OBS & INT --> RPT[DFIR-XX.md + .json]
```

## 10. Deployment architecture
```mermaid
flowchart TB
  subgraph Simulation [Simulation profile — EXECUTED]
    P[Python process: API + engines + simulator] --- DB[(SQLite)] --- FS[(Evidence store)]
  end
  subgraph LocalSOC [Local Core / Local SOC — NOT_RUN, compose.yaml]
    API2[nexus-api container] --- PG[(PostgreSQL)] --- KC[Keycloak]
    FB[Fluent Bit] --> KAF[Kafka] --> API2
    API2 --> OS[OpenSearch]
    PR[Prometheus] --> GR[Grafana]
  end
  subgraph Cloud [Cloud/Kubernetes — BLOCKED: no account]
    CT[CloudTrail] & K8A[K8s audit] & FAL[Falco/Tetragon]
  end
```

## 11. Data model
```mermaid
erDiagram
  ASSET ||--o{ EVENT : "asset_id"
  IDENTITY ||--o{ EVENT : "user_id"
  EVENT }o--o{ ALERT : "source_event_ids"
  RULE ||--o{ ALERT : "rule_id"
  ALERT }o--|| CORRELATION_GROUP : "alert_ids"
  CORRELATION_GROUP ||--o| INCIDENT : "group_id"
  INCIDENT ||--o{ TIMELINE_ENTRY : ""
  INCIDENT ||--o{ RESPONSE_JOB : "incident_id"
  INCIDENT ||--o{ EVIDENCE : "incident_id"
  EVIDENCE ||--o{ CUSTODY : ""
  INDICATOR }o--o{ ALERT : "enrichment"
  FINDING }o--|| ASSET : "asset_id"
```

## 12. Authentication and authorization
```mermaid
flowchart LR
  REQ[HTTP request] --> CID[assign/validate X-Correlation-ID] --> PROF{profile = simulation?}
  PROF -- no --> FC[503 fail closed unless OIDC configured — validation not implemented]
  PROF -- yes --> TOK{valid bearer?} -- no --> U401[401 + audit]
  TOK --> RL{rate limit} -- exceeded --> R429[429]
  RL --> PERM{role has permission?} -- no --> F403[403 + audit]
  PERM --> DOM[domain checks: self-approval, scope, transitions, evidence roles] --> AUD[(audit_log)]
```

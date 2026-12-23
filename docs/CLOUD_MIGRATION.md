# Cloud and enterprise migration plan

1. **Isolated accounts**: dedicated AWS sandbox account (or Azure subscription) with an organisation trail delivered
   to a log bucket; never production. Read-only `nexus-reader` role for log access.
2. **Collection**: CloudTrail → S3 → SQS → collector → `POST /api/v1/events` with envelopes `{source: cloudtrail, raw}`
   (parser already handles CloudTrail records). Kubernetes: API-server audit webhook + Falco/Tetragon DaemonSets
   exporting JSON through Fluent Bit.
3. **Response adapters**: implement `observe/apply/restore` with boto3 for `deactivate_access_key` (iam:UpdateAccessKey),
   `remediate_public_bucket` (s3:PutPublicAccessBlock) and Kubernetes NetworkPolicy for `isolate_workload`. Scope the
   adapter role to tagged lab resources only (`nexus-lab=true` condition keys); keep dry-run as the default.
4. **Verification**: replay the 42 scenarios as benign API actions against tagged lab resources; mark integrations
   LIVE_CLOUD only after observed events and verified postconditions match.
5. **Enterprise lab**: isolated hypervisor network with Windows (Sysmon + Wazuh agent) and Linux (auditd/osquery)
   VMs; Atomic Red Team tests individually reviewed and limited to benign tests in that network.
6. **Platform hardening first**: OIDC validation, PostgreSQL, TLS, secrets manager.

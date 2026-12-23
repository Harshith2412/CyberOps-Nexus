# Hunt catalog

Sample execution = run over the dev simulation event store (evaluation/results/hunts.json). OpenSearch translations: hunting/opensearch/<id>.json (NOT_RUN against a cluster).

## HUNT-ID-01 — Accounts with abnormal authentication failures (v1)
- **Hypothesis:** An attacker is guessing passwords for specific accounts at a rate below alerting thresholds.
- **Data sources:** windows_security, linux_auth, vpn
- **Logic:** `[["event_category", "eq", "authentication"], ["outcome", "eq", "failure"]]` grouped by ['user_id']
- **Expected results:** Mostly 0-2 failures per account per day; outliers listed.
- **Sample execution:** 47 matching events, 7 result rows
- **Interpretation:** Accounts at the top with failures from several sources are suspicious.
- **Follow-up:** Pivot to HUNT-ID-02 for the same accounts; check NX-A-001/NX-A-003 alerts.
- **Known limitations:** Does not separate typos from guessing.

## HUNT-ID-02 — Successful logons from sources outside the identity baseline (v1)
- **Hypothesis:** Valid credentials are used from infrastructure the user does not normally use.
- **Data sources:** windows_security, linux_auth, vpn
- **Logic:** `[["event_category", "eq", "authentication"], ["outcome", "eq", "success"], ["source_ip", "nin_baseline", ["user_sources", "user_id"]]]` grouped by ['user_id', 'source_ip']
- **Expected results:** Few rows; travel and new devices appear here.
- **Sample execution:** 16 matching events, 11 result rows
- **Interpretation:** Unfamiliar internet sources for privileged users are the highest priority.
- **Follow-up:** Check MFA logs and device inventory; open investigation if unexplained.
- **Known limitations:** Identities without baseline are excluded.

## HUNT-ID-03 — Recently modified privileged groups (v1)
- **Hypothesis:** Privilege escalation was performed via group membership changes.
- **Data sources:** windows_security, linux_auth
- **Logic:** `[["event_category", "eq", "iam"], ["event_type", "eq", "group_member_added"], ["attributes.group", "in_ref", "admin_groups"]]` grouped by ['attributes.group', 'user_id']
- **Expected results:** Only approved admins.
- **Sample execution:** 2 matching events, 2 result rows
- **Interpretation:** Any non-approved member is a finding.
- **Follow-up:** Validate change tickets; consider SOAR-13 removal.
- **Known limitations:** Nested groups are not expanded.

## HUNT-ID-04 — Logons outside working-hour baselines (v1)
- **Hypothesis:** Compromised accounts are used when legitimate owners are offline.
- **Data sources:** windows_security, vpn
- **Logic:** `[["event_category", "eq", "authentication"], ["outcome", "eq", "success"], ["user_id", "outside_hours", "user_hours"]]` grouped by ['user_id']
- **Expected results:** Some on-call/overtime activity.
- **Sample execution:** 3 matching events, 2 result rows
- **Interpretation:** Combine with source novelty (HUNT-ID-02).
- **Follow-up:** Ask the user's manager about the activity.
- **Known limitations:** Static UTC hour baselines.

## HUNT-ID-05 — Disabled or departed identities attempting access (v1)
- **Hypothesis:** Credentials of departed staff are still in use.
- **Data sources:** windows_security, linux_auth
- **Logic:** `[["event_category", "eq", "authentication"], ["identity.status", "eq", "disabled"]]` grouped by ['user_id', 'source_ip']
- **Expected results:** Zero rows.
- **Sample execution:** 1 matching events, 1 result rows
- **Interpretation:** Any row needs owner identification of the source.
- **Follow-up:** Find stale jobs/credentials; rotate.
- **Known limitations:** Depends on inventory status.

## HUNT-EP-01 — Processes not on the allowlist (v1)
- **Hypothesis:** Unapproved tooling was executed on endpoints.
- **Data sources:** sysmon, osquery
- **Logic:** `[["event_category", "eq", "process"], ["process_name", "nin_ref", "approved_processes"]]` grouped by ['process_name', 'hostname']
- **Expected results:** Rare binaries only.
- **Sample execution:** 5 matching events, 5 result rows
- **Interpretation:** Single-host rare binaries are higher priority than fleet-wide ones.
- **Follow-up:** Hash lookup; YARA scan of collected sample.
- **Known limitations:** Name-based.

## HUNT-EP-02 — Shells spawned by office or server processes (v1)
- **Hypothesis:** Document or web exploitation led to command execution.
- **Data sources:** sysmon, tetragon
- **Logic:** `[["event_category", "in", ["process", "container"]], ["process_name", "in", ["powershell.exe", "cmd.exe", "bash", "sh"]], ["parent_process", "nin", ["explorer.exe", "bash", "sshd", "sudo", "cron", "systemd", "tini"]]]` grouped by ['hostname', 'parent_process', 'process_name']
- **Expected results:** Few rows.
- **Sample execution:** 3 matching events, 3 result rows
- **Interpretation:** Office -> shell is high priority.
- **Follow-up:** Collect process tree (SOAR-19).
- **Known limitations:** Parent names only.

## HUNT-EP-03 — Execution from user-writable temporary paths (v1)
- **Hypothesis:** Payloads are staged in temp/download folders.
- **Data sources:** sysmon, osquery
- **Logic:** `[["event_category", "eq", "process"], ["file_path", "regex", "(\\\\Temp\\\\|\\\\Downloads\\\\|^/tmp/|^/dev/shm/)"]]` grouped by ['hostname', 'file_path']
- **Expected results:** Installers.
- **Sample execution:** 0 matching events, 0 result rows
- **Interpretation:** Unsigned binaries in Temp executed by users.
- **Follow-up:** Retrieve file metadata; YARA.
- **Known limitations:** Path-based.

## HUNT-EP-04 — Persistence mechanisms created without change ids (v1)
- **Hypothesis:** Persistence was installed (services, tasks, run keys).
- **Data sources:** windows_security, sysmon
- **Logic:** `[["event_category", "eq", "configuration"], ["event_type", "in", ["service_created", "scheduled_task_created", "scheduled_task_modified", "startup_modified"]], ["change_id", "not_approved", "approved_changes"]]` grouped by ['hostname', 'event_type']
- **Expected results:** Rare.
- **Sample execution:** 2 matching events, 2 result rows
- **Interpretation:** Hosts with multiple mechanisms are priority.
- **Follow-up:** Export configs as evidence.
- **Known limitations:** Change ids must be propagated.

## HUNT-EP-05 — Hosts missing or interrupting security telemetry (v1)
- **Hypothesis:** Monitoring was tampered with to hide activity.
- **Data sources:** nexus_heartbeat, wazuh
- **Logic:** `[["event_category", "eq", "telemetry"], ["event_type", "in", ["agent_stopped", "log_forwarder_stopped"]]]` grouped by ['hostname']
- **Expected results:** Maintenance only.
- **Sample execution:** 0 matching events, 0 result rows
- **Interpretation:** Stops without change ids.
- **Follow-up:** Correlate with other activity on the host in the gap.
- **Known limitations:** Silent failures show as heartbeat gaps (NX-I-081/082).

## HUNT-NET-01 — Communication outside approved zone flows (v1)
- **Hypothesis:** Segmentation is bypassed for lateral movement or exfiltration.
- **Data sources:** firewall, zeek_conn
- **Logic:** `[["event_category", "eq", "network"], ["network_zone", "exists"], ["destination_zone", "exists"], [["network_zone", "destination_zone"], "nin_ref", "approved_flows"]]` grouped by ['network_zone', 'destination_zone', 'source_ip']
- **Expected results:** Zero allowed flows.
- **Sample execution:** 1 matching events, 1 result rows
- **Interpretation:** Allowed (success) unapproved flows indicate firewall misconfiguration.
- **Follow-up:** Review firewall rule; SOAR-14 if malicious.
- **Known limitations:** Zone mapping from IP plan.

## HUNT-NET-02 — Assets communicating with threat-intelligence indicators (v1)
- **Hypothesis:** Hosts contact known-bad infrastructure.
- **Data sources:** zeek_conn, zeek_dns
- **Logic:** `[["event_category", "in", ["network", "dns"]], ["*", "any", [["destination_ip", "ioc", {"type": "ip", "min_confidence": 0}], ["destination_domain", "ioc", {"type": "domain", "min_confidence": 0}]]]]` grouped by ['source_ip']
- **Expected results:** Few rows; includes low-confidence matches.
- **Sample execution:** 3 matching events, 3 result rows
- **Interpretation:** Low-confidence-only matches are leads, not findings.
- **Follow-up:** Check indicator provenance and process attribution.
- **Known limitations:** Indicator quality.

## HUNT-NET-03 — Admin protocols from non-management zones (v1)
- **Hypothesis:** Remote administration originates outside the jump host.
- **Data sources:** zeek_conn, firewall
- **Logic:** `[["event_category", "eq", "network"], ["destination_port", "in_ref", "admin_ports"], ["network_zone", "nin_ref", "admin_source_zones"]]` grouped by ['source_ip', 'destination_ip', 'destination_port']
- **Expected results:** Engineers to build servers.
- **Sample execution:** 29 matching events, 5 result rows
- **Interpretation:** Workstation-to-DC RDP is high priority.
- **Follow-up:** Session recording review.
- **Known limitations:** Port-based.

## HUNT-NET-04 — Top DNS talkers and unapproved domains (v1)
- **Hypothesis:** DNS is used for tunnelling or to reach new infrastructure.
- **Data sources:** zeek_dns
- **Logic:** `[["event_category", "eq", "dns"], ["destination_domain", "not_suffix_ref", "approved_domains"]]` grouped by ['source_ip', 'destination_domain']
- **Expected results:** New SaaS.
- **Sample execution:** 356 matching events, 356 result rows
- **Interpretation:** Long random subdomains suggest tunnelling.
- **Follow-up:** Domain reputation; block via SOAR-14 if malicious.
- **Known limitations:** No entropy scoring.

## HUNT-NET-05 — Hosts with many denied connections (v1)
- **Hypothesis:** A host is scanning or beaconing to blocked destinations.
- **Data sources:** firewall, zeek_conn
- **Logic:** `[["event_category", "eq", "network"], ["outcome", "eq", "denied"]]` grouped by ['source_ip']
- **Expected results:** Misconfigured apps.
- **Sample execution:** 26 matching events, 1 result rows
- **Interpretation:** Many distinct destinations suggests scanning.
- **Follow-up:** Pivot to process on the host.
- **Known limitations:** Deny logging required.

## HUNT-CL-01 — IAM changes by non-provisioning identities (v1)
- **Hypothesis:** IAM is modified outside the deployment pipeline.
- **Data sources:** cloudtrail
- **Logic:** `[["event_category", "eq", "cloud"], ["cloud_action", "in_ref", "privileged_cloud_actions"], ["user_id", "nin_ref", "cloud_provisioners"]]` grouped by ['user_id', 'cloud_action']
- **Expected results:** Rare break-glass use.
- **Sample execution:** 1 matching events, 1 result rows
- **Interpretation:** Self-granted permissions are critical.
- **Follow-up:** IR-11.
- **Known limitations:** AWS only.

## HUNT-CL-02 — Cloud API activity outside approved regions (v1)
- **Hypothesis:** Resources are being created in unmonitored regions.
- **Data sources:** cloudtrail
- **Logic:** `[["event_category", "eq", "cloud"], ["cloud_region", "nin_ref", "approved_regions"]]` grouped by ['user_id', 'cloud_region']
- **Expected results:** Zero.
- **Sample execution:** 0 matching events, 0 result rows
- **Interpretation:** RunInstances in new regions suggests mining.
- **Follow-up:** Inventory resources in region.
- **Known limitations:** Needs org trail.

## HUNT-CL-03 — Denied cloud API calls by identity (v1)
- **Hypothesis:** A principal is enumerating permissions.
- **Data sources:** cloudtrail
- **Logic:** `[["event_category", "eq", "cloud"], ["outcome", "eq", "denied"]]` grouped by ['user_id']
- **Expected results:** Deploy misconfigurations.
- **Sample execution:** 12 matching events, 1 result rows
- **Interpretation:** Diverse denied services suggests enumeration.
- **Follow-up:** IR-12.
- **Known limitations:** Only AccessDenied.

## HUNT-CL-04 — Exposure and logging control changes (v1)
- **Hypothesis:** Defensive cloud controls were weakened.
- **Data sources:** cloudtrail
- **Logic:** `[["event_category", "eq", "cloud"], ["cloud_action", "in", ["PutBucketAcl", "PutBucketPolicy", "DeletePublicAccessBlock", "StopLogging", "DeleteTrail", "PutRetentionPolicy", "AuthorizeSecurityGroupIngress", "DeleteBucketEncryption"]]]` grouped by ['cloud_action', 'resource_id']
- **Expected results:** Pipeline changes.
- **Sample execution:** 3 matching events, 3 result rows
- **Interpretation:** Changes by humans need tickets.
- **Follow-up:** IR-13/IR-14.
- **Known limitations:** Content not diffed.

## HUNT-CL-05 — Access key usage by key id (v1)
- **Hypothesis:** Dormant or leaked keys are in use.
- **Data sources:** cloudtrail
- **Logic:** `[["event_category", "eq", "cloud"], ["attributes.access_key_id", "exists"]]` grouped by ['attributes.access_key_id', 'user_id', 'source_ip']
- **Expected results:** Known automation.
- **Sample execution:** 42 matching events, 3 result rows
- **Interpretation:** Keys used from new IPs or after long dormancy.
- **Follow-up:** SOAR-16 deactivation.
- **Known limitations:** Console sessions have no key id.

## HUNT-K8S-01 — Workloads deviating from approved images or security context (v1)
- **Hypothesis:** Unapproved or privileged workloads were deployed.
- **Data sources:** k8s_audit
- **Logic:** `[["event_category", "eq", "kubernetes"], ["action", "in", ["create", "update", "patch"]], ["*", "any", [["container_image", "nin_ref", "approved_images"], ["attributes.privileged", "eq", true], ["attributes.host_path", "eq", true]]], ["kubernetes_namespace", "nin_ref", "security_namespaces"]]` grouped by ['kubernetes_namespace', 'workload_id', 'user_id']
- **Expected results:** Zero.
- **Sample execution:** 2 matching events, 2 result rows
- **Interpretation:** Admitted (success) rows are higher priority than denied.
- **Follow-up:** IR-15.
- **Known limitations:** First container only.

## HUNT-K8S-02 — Exec sessions and secret reads by identity (v1)
- **Hypothesis:** Interactive access or credential harvesting inside the cluster.
- **Data sources:** k8s_audit
- **Logic:** `[["event_category", "eq", "kubernetes"], ["*", "any", [["attributes.subresource", "eq", "exec"], ["attributes.resource", "eq", "secrets"]]]]` grouped by ['user_id', 'kubernetes_namespace']
- **Expected results:** Controllers and on-call.
- **Sample execution:** 41 matching events, 2 result rows
- **Interpretation:** Service accounts reading secrets in other namespaces.
- **Follow-up:** IR-16.
- **Known limitations:** Mounted secrets invisible.

## HUNT-K8S-03 — Runtime alerts and unexpected process executions (v1)
- **Hypothesis:** Containers run processes outside their purpose.
- **Data sources:** falco, tetragon
- **Logic:** `[["event_category", "eq", "container"]]` grouped by ['workload_id', 'process_name']
- **Expected results:** Baseline processes.
- **Sample execution:** 41 matching events, 2 result rows
- **Interpretation:** Shells/network tools in app containers.
- **Follow-up:** SOAR-18 isolation (approval).
- **Known limitations:** Sensor coverage.

## HUNT-APP-01 — Admin route access by non-admins (v1)
- **Hypothesis:** Broken access control is being probed.
- **Data sources:** api_gateway
- **Logic:** `[["event_category", "eq", "application"], ["api_route", "in_ref", "admin_routes"], ["user_id", "nin_ref", "approved_admins"]]` grouped by ['user_id', 'api_route', 'http_status']
- **Expected results:** Zero 2xx rows.
- **Sample execution:** 0 matching events, 0 result rows
- **Interpretation:** 2xx responses mean a real access-control failure.
- **Follow-up:** IR-17; notify app owner.
- **Known limitations:** Exact routes.

## HUNT-APP-02 — Cross-tenant denials and validation errors by client (v1)
- **Hypothesis:** IDOR or injection probing against tenant boundaries.
- **Data sources:** app
- **Logic:** `[["event_category", "eq", "application"], ["attributes.event", "in", ["cross_tenant_denied", "validation_error", "upload_rejected"]]]` grouped by ['source_ip', 'user_id', 'attributes.event']
- **Expected results:** Low counts.
- **Sample execution:** 4 matching events, 1 result rows
- **Interpretation:** Same client across multiple event types.
- **Follow-up:** WAF review.
- **Known limitations:** App must emit events.

## HUNT-APP-03 — Sensitive routes accessed outside owning departments (v1)
- **Hypothesis:** Users access payroll/HR data without need-to-know.
- **Data sources:** api_gateway
- **Logic:** `[["event_category", "eq", "application"], ["api_route", "regex", "^/api/v1/(payroll|hr/records|ledger/accounts)"], ["identity.department", "nin", ["Human Resources", "Finance"]]]` grouped by ['user_id', 'api_route']
- **Expected results:** Admins/service accounts.
- **Sample execution:** 1 matching events, 1 result rows
- **Interpretation:** Combine with authentication anomalies (HUNT-MS-03).
- **Follow-up:** Data-owner review.
- **Known limitations:** Department-based.

## HUNT-MS-01 — Assets with both high-risk vulnerabilities and detections (v1)
- **Hypothesis:** Vulnerable assets show suspicious activity.
- **Data sources:** detections, vulnerability_scans
- **Logic:** `[["event_category", "eq", "detection"], ["asset_id", "vuln_gte", 7.0]]` grouped by ['asset_id', 'rule_id']
- **Expected results:** Few rows.
- **Sample execution:** 3 matching events, 3 result rows
- **Interpretation:** Does not prove exploitation.
- **Follow-up:** IR-19.
- **Known limitations:** Asset-level relation only.

## HUNT-MS-02 — Repeated detections involving the same user (v1)
- **Hypothesis:** One identity is the common thread in multiple alerts.
- **Data sources:** detections
- **Logic:** `[["event_category", "eq", "detection"], ["user_id", "exists"]]` grouped by ['user_id']
- **Expected results:** Few users.
- **Sample execution:** 52 matching events, 12 result rows
- **Interpretation:** Users across categories A+G or A+D are priority.
- **Follow-up:** Open incident if not already grouped.
- **Known limitations:** Attribution quality.

## HUNT-MS-03 — Sensitive data access by identities with authentication anomalies (v1)
- **Hypothesis:** Compromised identities are used to access sensitive data.
- **Data sources:** detections
- **Logic:** `[["event_category", "eq", "detection"], ["attributes.rule_category", "in", ["A", "H"]]]` grouped by ['user_id']
- **Expected results:** Zero or few.
- **Sample execution:** 28 matching events, 2 result rows
- **Interpretation:** Strong lead for data-exposure incident.
- **Follow-up:** IR-18.
- **Known limitations:** Needs both categories.

## HUNT-MS-04 — Repeated detections involving the same host (v1)
- **Hypothesis:** A host is repeatedly involved in independent detections.
- **Data sources:** detections
- **Logic:** `[["event_category", "eq", "detection"], ["hostname", "exists"]]` grouped by ['hostname']
- **Expected results:** Few hosts.
- **Sample execution:** 39 matching events, 11 result rows
- **Interpretation:** Critical assets first.
- **Follow-up:** Consider endpoint containment (SOAR-09).
- **Known limitations:** Network attribution by IP.


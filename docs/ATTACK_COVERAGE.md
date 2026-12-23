# MITRE ATT&CK coverage (tested defensive observations)

Coverage means: at least one executable rule mapped to the technique passed its positive/negative tests and, where listed, fired in a simulated validation scenario. It does **not** mean comprehensive detection of the technique.

Rules intentionally without ATT&CK mapping (operational/availability controls): NX-B-011, NX-C-021, NX-C-022, NX-C-029, NX-E-046, NX-E-050, NX-F-059, NX-G-062, NX-G-063, NX-G-064, NX-H-074, NX-I-082, NX-I-085, NX-I-087, NX-I-088, NX-I-089, NX-I-090, NX-J-100.

| Technique | Tactic | Rule | Telemetry | Validation scenarios | Test | Confidence | Limitations |
|---|---|---|---|---|---|---|---|
| T1005 | collection | NX-H-071 | file_audit, s3_data_events | - | passed | 0.55 | Count-based; no byte volume. |
| T1005 | collection | NX-H-072 | file_audit, s3_data_events | SCN-37 | passed | 0.95 | Only planted canaries. |
| T1005 | collection | NX-H-077 | s3_data_events, file_audit | - | passed | 0.7 | Path-based. |
| T1213 | collection | NX-G-070 | api_gateway | - | passed | 0.6 | Department-based baseline only. |
| T1213 | collection | NX-H-073 | file_audit, s3_data_events | - | passed | 0.65 | Path-prefix definition of protected. |
| T1213 | collection | NX-H-075 | db_audit | - | passed | 0.7 | Requires DB audit logging. |
| T1530 | collection | NX-E-041 | cloudtrail | SCN-25 | passed | 0.8 | Object-level ACLs not covered. |
| T1530 | collection | NX-H-079 | db_audit, s3_data_events | - | passed | 0.55 | Static threshold per identity class. |
| T1530 | collection | NX-J-097 | detections | - | passed | 0.8 | Actor attribution must match. |
| T1071 | command-and-control | NX-C-028 | zeek_conn, zeek_dns, firewall, threat_intel | SCN-20, SCN-39, SCN-41 | passed | 0.7 | Quality depends entirely on intel feeds; synthetic indicators in the lab. |
| T1071 | command-and-control | NX-J-096 | detections, threat_intel | SCN-39 | passed | 0.85 | Network-only corroboration is not counted by this rule. |
| T1071.004 | command-and-control | NX-C-025 | zeek_dns, suricata | SCN-19 | passed | 0.35 | Allowlist maintenance burden; DoH bypasses DNS visibility. |
| T1071.004 | command-and-control | NX-C-027 | zeek_dns, suricata | SCN-19 | passed | 0.5 | Count-based; low-and-slow tunnelling is missed. |
| T1105 | command-and-control | NX-G-067 | app | - | passed | 0.55 | Reasons are application-defined. |
| T1110 | credential-access | NX-A-003 | windows_security, linux_auth | SCN-03, SCN-38 | passed | 0.75 | Failures and success must share the same user_id value. |
| T1110 | credential-access | NX-G-061 | app, api_gateway | SCN-34 | passed | 0.6 | Per-source only. |
| T1110.001 | credential-access | NX-A-001 | windows_security, linux_auth, vpn | SCN-01, SCN-03 | passed | 0.6 | Slow brute force below 5 attempts per 5 minutes is not detected by this rule. |
| T1110.003 | credential-access | NX-A-002 | windows_security, linux_auth | SCN-02 | passed | 0.7 | Distributed spraying from many sources is not grouped. |
| T1528 | credential-access | NX-F-056 | falco | - | passed | 0.65 | Depends on Falco ruleset. |
| T1552.007 | credential-access | NX-F-058 | k8s_audit | SCN-32 | passed | 0.7 | Secrets mounted as volumes are not API reads. |
| T1556 | credential-access | NX-A-010 | idp_audit | - | passed | 0.75 | Requires IdP audit events in NCSE form. |
| T1556 | credential-access | NX-B-017 | sysmon, wazuh | SCN-15 | passed | 0.7 | Only listed targets. |
| T1556.006 | credential-access | NX-D-040 | cloudtrail | - | passed | 0.75 | None beyond trail coverage. |
| T1070.001 | defense-evasion | NX-I-084 | windows_security | - | passed | 0.8 | Linux auditd changes need equivalent mapping. |
| T1112 | defense-evasion | NX-B-017 | sysmon, wazuh | SCN-15 | passed | 0.7 | Only listed targets. |
| T1535 | defense-evasion | NX-D-037 | cloudtrail | - | passed | 0.6 | Requires organisation-wide trail. |
| T1562 | defense-evasion | NX-H-078 | dlp | - | passed | 0.7 | DLP product must emit change events. |
| T1562 | defense-evasion | NX-I-083 | nexus_config_audit | - | passed | 0.7 | Requires config audit feed. |
| T1562.001 | defense-evasion | NX-B-018 | wazuh, nexus_agent | - | passed | 0.8 | Silent kills without a stop event are covered by NX-I-082 instead. |
| T1562.001 | defense-evasion | NX-F-060 | nexus_heartbeat | - | passed | 0.7 | A sensor never seen reporting is not tracked. |
| T1562.001 | defense-evasion | NX-I-086 | nexus_audit | - | passed | 0.85 | Platform-internal control. |
| T1562.002 | defense-evasion | NX-I-084 | windows_security | - | passed | 0.8 | Linux auditd changes need equivalent mapping. |
| T1562.006 | defense-evasion | NX-I-081 | nexus_heartbeat | - | passed | 0.7 | Hosts never seen are not tracked. |
| T1562.007 | defense-evasion | NX-E-042 | cloudtrail | SCN-27 | passed | 0.6 | Change-ticket linkage not available in CloudTrail. |
| T1562.007 | defense-evasion | NX-E-043 | cloudtrail | - | passed | 0.8 | Load-balancer listeners are not evaluated. |
| T1562.007 | defense-evasion | NX-J-097 | detections | - | passed | 0.8 | Actor attribution must match. |
| T1562.008 | defense-evasion | NX-E-044 | cloudtrail | SCN-26 | passed | 0.9 | PutEventSelectors is flagged regardless of content. |
| T1562.008 | defense-evasion | NX-E-047 | cloudtrail | - | passed | 0.65 | Only CloudWatch Logs retention. |
| T1578.002 | defense-evasion | NX-E-045 | cloudtrail | - | passed | 0.55 | Spot fleets and ASGs launched via service roles appear as the service. |
| T1046 | discovery | NX-C-024 | zeek_conn, firewall, suricata | - | passed | 0.7 | Slow scans spread over more than two minutes evade this rule. |
| T1526 | discovery | NX-D-036 | cloudtrail | SCN-28 | passed | 0.6 | Errors other than AccessDenied are not counted. |
| T1059 | execution | NX-B-012 | sysmon, tetragon | SCN-10, SCN-16 | passed | 0.75 | Only listed pairs are detected. |
| T1059 | execution | NX-F-055 | tetragon, falco | SCN-31 | passed | 0.7 | Workloads without a baseline entry are not evaluated. |
| T1059 | execution | NX-J-092 | detections | - | passed | 0.8 | Endpoint detections need user attribution. |
| T1059 | execution | NX-J-094 | detections | - | passed | 0.75 | Network detections need host attribution via inventory IP. |
| T1204.002 | execution | NX-B-013 | sysmon, osquery, linux_auth | - | passed | 0.6 | Path-based; other user-writable paths are not covered. |
| T1609 | execution | NX-F-054 | k8s_audit | - | passed | 0.6 | Ephemeral debug containers not covered. |
| T1610 | execution | NX-F-051 | k8s_audit | SCN-29 | passed | 0.75 | Only the first container image is evaluated. |
| T1610 | execution | NX-J-099 | detections | - | passed | 0.85 | Workload naming must be consistent across audit and runtime telemetry. |
| T1048 | exfiltration | NX-H-076 | dlp, data_audit | - | passed | 0.7 | Only instrumented transfer channels. |
| T1485 | impact | NX-E-048 | cloudtrail | - | passed | 0.65 | Deletion via service roles appears under the service. |
| T1490 | impact | NX-E-049 | cloudtrail | - | passed | 0.7 | AWS Backup only. |
| T1565.001 | impact | NX-B-020 | wazuh_syscheck | SCN-11, SCN-40 | passed | 0.6 | Only paths configured in FIM are observed. |
| T1565.001 | impact | NX-H-080 | file_audit | - | passed | 0.65 | Will be noisy without owner mapping. |
| T1078 | initial-access | NX-A-004 | windows_security, linux_auth, inventory | SCN-04 | passed | 0.85 | Depends on HR offboarding being reflected in the inventory. |
| T1078 | initial-access | NX-A-007 | windows_security, linux_auth, vpn | - | passed | 0.4 | Static hour baselines do not adapt to time zones or shift changes. |
| T1078 | initial-access | NX-A-008 | windows_security, linux_auth, vpn | SCN-03, SCN-06, SCN-38 | passed | 0.5 | Identities without a baseline are not evaluated. |
| T1078 | initial-access | NX-A-009 | windows_security, linux_auth, vpn, app | SCN-07 | passed | 0.6 | Sessions sharing a NAT address count as one source. |
| T1078 | initial-access | NX-A-011 | nexus_access_review | SCN-08 | passed | 0.85 | Depends on the access-review job cadence. |
| T1078 | initial-access | NX-G-065 | api_gateway | - | passed | 0.7 | Exact-route matching. |
| T1078 | initial-access | NX-G-069 | api_gateway | - | passed | 0.65 | Exact route baseline. |
| T1078 | initial-access | NX-J-091 | detections | SCN-38 | passed | 0.85 | Requires both detections to carry the same user_id. |
| T1078 | initial-access | NX-J-092 | detections | - | passed | 0.8 | Endpoint detections need user attribution. |
| T1078 | initial-access | NX-J-098 | detections | - | passed | 0.75 | App events need user attribution. |
| T1078.004 | initial-access | NX-D-034 | cloudtrail | - | passed | 0.55 | Federated sessions may present the IdP's IP rather than the user's. |
| T1078.004 | initial-access | NX-D-035 | cloudtrail | SCN-24, SCN-42 | passed | 0.8 | Dormancy list must be maintained from credential reports. |
| T1078.004 | initial-access | NX-D-038 | cloudtrail | - | passed | 0.7 | Only CloudTrail AssumeRole with roleArn is parsed. |
| T1078.004 | initial-access | NX-D-039 | cloudtrail | - | passed | 0.7 | List-based definition of privileged actions. |
| T1078.004 | initial-access | NX-J-093 | detections | - | passed | 0.8 | Federated identities must map to the same user_id. |
| T1133 | initial-access | NX-C-030 | vpn | SCN-22 | passed | 0.55 | GeoIP accuracy. |
| T1190 | initial-access | NX-G-068 | app, api_gateway | - | passed | 0.6 | Payload content is not inspected (redacted at ingestion). |
| T1190 | initial-access | NX-J-095 | detections, vulnerability_scans | SCN-40 | passed | 0.7 | Asset-level, not component-level, relationship. |
| T1021 | lateral-movement | NX-C-023 | zeek_conn, firewall, sysmon | SCN-21 | passed | 0.65 | Lateral movement over non-admin ports is not covered. |
| T1021 | lateral-movement | NX-C-026 | zeek_conn, firewall | - | passed | 0.55 | Encrypted tunnels over 443 are not identified. |
| T1021 | lateral-movement | NX-J-094 | detections | - | passed | 0.75 | Network detections need host attribution via inventory IP. |
| T1053.005 | persistence | NX-B-014 | windows_security | SCN-13 | passed | 0.6 | Task content is not parsed. |
| T1098 | persistence | NX-A-005 | windows_security, linux_auth | SCN-05, SCN-38 | passed | 0.8 | Nested group membership changes are not expanded. |
| T1098 | persistence | NX-B-019 | windows_security, linux_auth | - | passed | 0.75 | Linux group changes only via usermod/gpasswd logs. |
| T1098 | persistence | NX-D-032 | cloudtrail | SCN-23 | passed | 0.7 | Policy content is not evaluated (see NX-D-033). |
| T1098 | persistence | NX-F-057 | k8s_audit | - | passed | 0.7 | Aggregated ClusterRoles changes are indirect. |
| T1098 | persistence | NX-G-066 | app | - | passed | 0.75 | Application must emit permission_change events. |
| T1098 | persistence | NX-J-091 | detections | SCN-38 | passed | 0.85 | Requires both detections to carry the same user_id. |
| T1098.003 | persistence | NX-D-033 | cloudtrail | - | passed | 0.8 | Custom inline admin-equivalent policies are not detected here. |
| T1136.001 | persistence | NX-A-006 | windows_security, linux_auth | - | passed | 0.7 | Naming-convention based; an innocuously named privileged account is missed here (see NX-A-005). |
| T1136.003 | persistence | NX-D-031 | cloudtrail | - | passed | 0.7 | CloudTrail (or equivalent) only; other providers require mapping. |
| T1543.003 | persistence | NX-B-015 | windows_security | SCN-12 | passed | 0.65 | Service modifications (not creation) are out of scope. |
| T1547.001 | persistence | NX-B-016 | sysmon | - | passed | 0.6 | Linux autostart (systemd user units) not covered. |
| T1611 | privilege-escalation | NX-F-052 | k8s_audit | SCN-30 | passed | 0.8 | Capabilities like SYS_ADMIN without privileged flag not covered. |
| T1611 | privilege-escalation | NX-F-053 | k8s_audit | - | passed | 0.75 | Path content not evaluated. |
| T1611 | privilege-escalation | NX-J-099 | detections | - | passed | 0.85 | Workload naming must be consistent across audit and runtime telemetry. |

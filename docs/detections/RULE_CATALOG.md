# Detection rule catalog

101 executable rules. Test columns come from evaluation/results/rule_tests.json.

| ID | Name | Kind | Severity | ATT&CK / category | Playbook | +test | -test |
|---|---|---|---|---|---|---|---|
| NX-A-001 | Repeated failed authentication for a single account | threshold | medium | T1110.001 | IR-01 | pass | pass |
| NX-A-002 | Authentication failures across multiple accounts | threshold | high | T1110.003 | IR-01 | pass | pass |
| NX-A-003 | Successful authentication following a failure burst | sequence | high | T1110 | IR-02 | pass | pass |
| NX-A-004 | Access attempt by a disabled account | single | high | T1078 | IR-01 | pass | pass |
| NX-A-005 | Unexpected privileged group membership | single | critical | T1098 | IR-03 | pass | pass |
| NX-A-006 | Unapproved administrator account creation | single | high | T1136.001 | IR-03 | pass | pass |
| NX-A-007 | Authentication outside the account's access baseline hours | single | low | T1078 | IR-01 | pass | pass |
| NX-A-008 | Authentication from an unfamiliar source | single | medium | T1078 | IR-01 | pass | pass |
| NX-A-009 | Suspicious concurrent session behavior | threshold | medium | T1078 | IR-02 | pass | pass |
| NX-A-010 | Unexpected MFA or authentication policy modification | single | high | T1556 | IR-03 | pass | pass |
| NX-A-011 | Expired privileged access grant still active | single | high | T1078 | IR-03 | pass | pass |
| NX-B-011 | Unapproved process execution | single | medium | _application-allowlisting_ | IR-04 | pass | pass |
| NX-B-012 | Unexpected parent-child process relationship | single | high | T1059 | IR-04 | pass | pass |
| NX-B-013 | Execution from an unauthorized temporary location | single | medium | T1204.002 | IR-04 | pass | pass |
| NX-B-014 | Unexpected scheduled task modification | single | medium | T1053.005 | IR-04 | pass | pass |
| NX-B-015 | Unapproved system service creation | single | high | T1543.003 | IR-04 | pass | pass |
| NX-B-016 | Unauthorized startup configuration modification | single | medium | T1547.001 | IR-04 | pass | pass |
| NX-B-017 | Sensitive host configuration modification | single | high | T1112, T1556 | IR-07 | pass | pass |
| NX-B-018 | Endpoint monitoring interruption | single | high | T1562.001 | IR-05 | pass | pass |
| NX-B-019 | Unexpected local privilege modification | single | high | T1098 | IR-03 | pass | pass |
| NX-B-020 | Endpoint file-integrity deviation | single | medium | T1565.001 | IR-07 | pass | pass |
| NX-C-021 | Unusual outbound connection volume | threshold | medium | _network-behaviour-volume_ | IR-08 | pass | pass |
| NX-C-022 | Repeated denied connections | threshold | medium | _policy-violation_ | IR-08 | pass | pass |
| NX-C-023 | Suspicious lateral connectivity pattern | threshold | high | T1021 | IR-08 | pass | pass |
| NX-C-024 | Unexpected internal network scanning indicators | threshold | high | T1046 | IR-08 | pass | pass |
| NX-C-025 | Connections to unapproved network destinations | single | low | T1071.004 | IR-10 | pass | pass |
| NX-C-026 | Unexpected administrative protocol usage | single | medium | T1021 | IR-08 | pass | pass |
| NX-C-027 | Abnormal DNS query volume | threshold | medium | T1071.004 | IR-10 | pass | pass |
| NX-C-028 | Connection to a threat-intelligence indicator | single | high | T1071 | IR-09 | pass | pass |
| NX-C-029 | Unauthorized cross-zone network communication | single | medium | _segmentation-policy_ | IR-08 | pass | pass |
| NX-C-030 | Unexpected VPN access behavior | single | medium | T1133 | IR-01 | pass | pass |
| NX-D-031 | Unexpected privileged cloud identity creation | single | high | T1136.003 | IR-11 | pass | pass |
| NX-D-032 | Unapproved role policy modification | single | high | T1098 | IR-11 | pass | pass |
| NX-D-033 | Expansion of cloud permissions outside baseline | single | critical | T1098.003 | IR-11 | pass | pass |
| NX-D-034 | Unusual cloud identity authentication activity | single | medium | T1078.004 | IR-12 | pass | pass |
| NX-D-035 | Unexpected use of a dormant access key | single | high | T1078.004 | IR-12 | pass | pass |
| NX-D-036 | Repeated denied cloud API requests | threshold | medium | T1526 | IR-12 | pass | pass |
| NX-D-037 | Cloud activity outside approved regions | single | medium | T1535 | IR-11 | pass | pass |
| NX-D-038 | Unapproved cross-account role assumption | single | high | T1078.004 | IR-11 | pass | pass |
| NX-D-039 | Unexpected cloud service identity usage | single | high | T1078.004 | IR-12 | pass | pass |
| NX-D-040 | Modification of cloud identity security controls | single | high | T1556.006 | IR-11 | pass | pass |
| NX-E-041 | Unexpected public storage configuration | single | critical | T1530 | IR-13 | pass | pass |
| NX-E-042 | Unapproved cloud security group modification | single | medium | T1562.007 | IR-13 | pass | pass |
| NX-E-043 | Workload exposure outside an approved network boundary | single | critical | T1562.007 | IR-13 | pass | pass |
| NX-E-044 | Cloud audit logging interruption | single | critical | T1562.008 | IR-14 | pass | pass |
| NX-E-045 | Unapproved cloud workload creation | single | medium | T1578.002 | IR-13 | pass | pass |
| NX-E-046 | Unexpected encryption configuration modification | single | high | _data-protection-control_ | IR-13 | pass | pass |
| NX-E-047 | Modification of cloud logging retention | single | medium | T1562.008 | IR-14 | pass | pass |
| NX-E-048 | Unauthorized cloud resource deletion event | single | high | T1485 | IR-13 | pass | pass |
| NX-E-049 | Unexpected backup configuration change | single | high | T1490 | IR-13 | pass | pass |
| NX-E-050 | Cloud infrastructure configuration drift | single | medium | _configuration-management_ | IR-13 | pass | pass |
| NX-F-051 | Unapproved container image deployment | single | high | T1610 | IR-15 | pass | pass |
| NX-F-052 | Unexpected privileged container configuration | single | critical | T1611 | IR-15 | pass | pass |
| NX-F-053 | Unauthorized host filesystem access configuration | single | high | T1611 | IR-15 | pass | pass |
| NX-F-054 | Unexpected interactive workload access | single | medium | T1609 | IR-16 | pass | pass |
| NX-F-055 | Container process activity outside baseline | single | high | T1059 | IR-16 | pass | pass |
| NX-F-056 | Unexpected workload identity access | single | high | T1528 | IR-16 | pass | pass |
| NX-F-057 | Kubernetes role or role-binding modification | single | high | T1098 | IR-15 | pass | pass |
| NX-F-058 | Unauthorized Kubernetes secret-access event | single | high | T1552.007 | IR-16 | pass | pass |
| NX-F-059 | Unexpected workload network communication | single | medium | _workload-network-policy_ | IR-16 | pass | pass |
| NX-F-060 | Runtime security sensor interruption | absence | high | T1562.001 | IR-05 | pass | pass |
| NX-G-061 | Repeated unsuccessful API authentication | threshold | medium | T1110 | IR-17 | pass | pass |
| NX-G-062 | Abnormal unauthorized API requests | threshold | medium | _authorization-failures_ | IR-17 | pass | pass |
| NX-G-063 | Repeated cross-tenant access-denial events | threshold | high | _tenant-isolation_ | IR-17 | pass | pass |
| NX-G-064 | Abnormal API request rates | threshold | medium | _abuse-rate_ | IR-17 | pass | pass |
| NX-G-065 | Unexpected administrative endpoint access | single | high | T1078 | IR-17 | pass | pass |
| NX-G-066 | Unauthorized application permission changes | single | high | T1098 | IR-03 | pass | pass |
| NX-G-067 | Suspicious file upload rejection patterns | threshold | medium | T1105 | IR-17 | pass | pass |
| NX-G-068 | Repeated invalid input validation events | threshold | medium | T1190 | IR-17 | pass | pass |
| NX-G-069 | Unexpected service account API activity | single | high | T1078 | IR-17 | pass | pass |
| NX-G-070 | Sensitive resource access outside application baseline | single | medium | T1213 | IR-18 | pass | pass |
| NX-H-071 | Unexpected large file-access volume | threshold | medium | T1005 | IR-18 | pass | pass |
| NX-H-072 | Sensitive-data canary access | single | critical | T1005 | IR-18 | pass | pass |
| NX-H-073 | Unauthorized protected document access | single | high | T1213 | IR-18 | pass | pass |
| NX-H-074 | Abnormal export request activity | threshold | medium | _bulk-export_ | IR-18 | pass | pass |
| NX-H-075 | Unexpected access to sensitive database tables | single | high | T1213 | IR-18 | pass | pass |
| NX-H-076 | Unapproved data transfer destination | single | high | T1048 | IR-18 | pass | pass |
| NX-H-077 | Unexpected access to backup data | single | high | T1005 | IR-18 | pass | pass |
| NX-H-078 | Modification of data protection policies | single | high | T1562 | IR-18 | pass | pass |
| NX-H-079 | Abnormal service-account data retrieval | threshold | medium | T1530 | IR-18 | pass | pass |
| NX-H-080 | Sensitive-file integrity modification | single | high | T1565.001 | IR-07 | pass | pass |
| NX-I-081 | Unexpected log collection interruption | absence | high | T1562.006 | IR-05 | pass | pass |
| NX-I-082 | Monitoring agent disabled or unavailable | absence | high | _monitoring-availability_ | IR-05 | pass | pass |
| NX-I-083 | Security policy modification outside approved change | single | high | T1562 | IR-07 | pass | pass |
| NX-I-084 | Unexpected audit configuration change | single | high | T1562.002, T1070.001 | IR-05 | pass | pass |
| NX-I-085 | Security evidence integrity mismatch | single | critical | _evidence-integrity_ | IR-20 | pass | pass |
| NX-I-086 | Unauthorized detection-rule disablement | single | high | T1562.001 | IR-05 | pass | pass |
| NX-I-087 | Unapproved incident closure attempt | single | medium | _process-integrity_ | IR-20 | pass | pass |
| NX-I-088 | Response execution without valid approval | single | high | _process-integrity_ | IR-20 | pass | pass |
| NX-I-089 | Security configuration drift following remediation | single | high | _remediation-assurance_ | IR-20 | pass | pass |
| NX-I-090 | Expired security policy exception with unresolved finding | single | medium | _vulnerability-governance_ | IR-19 | pass | pass |
| NX-J-091 | Authentication anomaly followed by privilege modification | sequence | critical | T1078, T1098 | IR-02 | pass | pass |
| NX-J-092 | Authentication anomaly followed by unusual endpoint activity | sequence | high | T1078, T1059 | IR-02 | pass | pass |
| NX-J-093 | Identity anomaly followed by unexpected cloud API actions | sequence | critical | T1078.004 | IR-12 | pass | pass |
| NX-J-094 | Network anomaly combined with suspicious endpoint events | threshold | high | T1021, T1059 | IR-08 | pass | pass |
| NX-J-095 | Known vulnerability combined with related suspicious observations | single | high | T1190 | IR-19 | pass | pass |
| NX-J-096 | Threat-intelligence match combined with endpoint evidence | threshold | critical | T1071 | IR-09 | pass | pass |
| NX-J-097 | Unapproved infrastructure change followed by external exposure | sequence | critical | T1562.007, T1530 | IR-13 | pass | pass |
| NX-J-098 | Suspicious application activity combined with identity anomalies | threshold | high | T1078 | IR-17 | pass | pass |
| NX-J-099 | Runtime security alert combined with unauthorized workload configuration | sequence | critical | T1610, T1611 | IR-16 | pass | pass |
| NX-J-100 | Multiple independent security alerts involving the same critical asset | threshold | critical | _alert-clustering_ | IR-02 | pass | pass |

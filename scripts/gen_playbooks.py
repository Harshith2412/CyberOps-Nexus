"""Generate the 20 incident-response playbooks (playbooks/IR-XX.yaml) from a structured table.
Each playbook contains the 15 required sections; domain-specific content comes from the table below."""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]

PB = [
    ("IR-01", "Suspicious employee authentication", ["NX-A-001", "NX-A-002", "NX-A-004", "NX-A-007", "NX-A-008", "NX-C-030"],
     ["authentication events for the identity (24h)", "source IP ownership/geo", "MFA prompt history", "device inventory"],
     ["Compare failure and success sources", "Check whether the source is in the identity baseline",
      "Contact the user out-of-band", "Search for post-logon activity (HUNT-ID-02, HUNT-MS-02)"],
     ["SOAR-11 revoke session", "SOAR-12 suspend account"], "identity", "Credential misuse may expose the user's data and access."),
    ("IR-02", "Suspected compromised privileged identity", ["NX-A-003", "NX-A-009", "NX-J-091", "NX-J-092", "NX-J-100"],
     ["privileged session logs", "group membership changes", "endpoint activity of the admin workstation/jump host"],
     ["Establish the first anomalous event", "Enumerate every change made by the identity", "Check for persistence"],
     ["SOAR-11 revoke session", "SOAR-12 suspend account", "SOAR-13 remove privileged membership"], "identity",
     "Domain-wide compromise is possible; treat as critical."),
    ("IR-03", "Unauthorized administrative access", ["NX-A-005", "NX-A-006", "NX-A-010", "NX-A-011", "NX-B-019", "NX-G-066"],
     ["group/role change events", "change tickets", "actor authentication context"],
     ["Verify a change ticket exists", "Identify the actor and how they authenticated", "List actions taken with the new privilege"],
     ["SOAR-13 remove privileged membership", "SOAR-12 suspend account"], "identity", "Privilege misuse across systems."),
    ("IR-04", "Suspicious endpoint process", ["NX-B-011", "NX-B-012", "NX-B-013", "NX-B-014", "NX-B-015", "NX-B-016"],
     ["process tree", "binary hash and signer", "persistence locations", "network connections of the process"],
     ["Hash and YARA-scan the binary (malware-analysis module)", "Review parent chain", "Check fleet prevalence (HUNT-EP-01)"],
     ["SOAR-09 endpoint containment"], "endpoint", "Single host compromise; possible lateral movement."),
    ("IR-05", "Endpoint security agent interruption", ["NX-B-018", "NX-I-081", "NX-I-082", "NX-I-084", "NX-F-060", "NX-I-086"],
     ["agent service state", "heartbeat timeline", "activity during the gap from other sources"],
     ["Determine whether the stop was administrative", "Reconstruct activity during the gap", "Restore the agent"],
     ["SOAR-09 endpoint containment (if tampering suspected)"], "telemetry", "Loss of visibility hides other activity."),
    ("IR-06", "Suspected endpoint malware event", ["NX-B-011", "NX-B-013", "NX-J-096"],
     ["sample metadata/hash", "YARA results", "static/sandbox report (if isolated sandbox exists)", "process + network evidence"],
     ["Register sample as evidence (never execute on host)", "Extract indicators from approved reports", "Scope via hunts"],
     ["SOAR-09 endpoint containment", "SOAR-14 destination block"], "endpoint", "Malware may spread or exfiltrate data."),
    ("IR-07", "Unauthorized file modification", ["NX-B-017", "NX-B-020", "NX-H-080", "NX-I-083"],
     ["FIM record with hashes", "file version history", "writer process/user"],
     ["Diff against known-good", "Identify the writer", "Check change window"],
     ["SOAR-09 endpoint containment", "restore file from backup (manual)"], "endpoint", "Integrity of systems or data."),
    ("IR-08", "Suspicious internal network communication", ["NX-C-021", "NX-C-022", "NX-C-023", "NX-C-024", "NX-C-026", "NX-C-029", "NX-J-094"],
     ["connection metadata (Zeek)", "firewall decisions", "process attribution on source host"],
     ["Map source/destination owners", "Check for successful sessions", "Correlate with endpoint detections"],
     ["SOAR-09 endpoint containment", "SOAR-14 destination block"], "network", "Lateral movement risk."),
    ("IR-09", "Threat-intelligence indicator match", ["NX-C-028", "NX-J-096"],
     ["indicator record (source, confidence, freshness)", "connection/DNS evidence", "endpoint process evidence"],
     ["Validate indicator provenance and expiry", "Confirm the host made the connection", "Hunt for other hosts (HUNT-NET-02)"],
     ["SOAR-14 destination block (only active, confidence>=80)", "SOAR-09 endpoint containment"], "network",
     "Possible command-and-control."),
    ("IR-10", "Abnormal DNS activity", ["NX-C-025", "NX-C-027"],
     ["DNS logs for source", "domain registration/reputation", "query entropy sample"],
     ["Check for tunnelling patterns", "Identify the querying process"], ["SOAR-14 destination block"], "network",
     "Data exfiltration over DNS."),
    ("IR-11", "Unauthorized cloud IAM modification", ["NX-D-031", "NX-D-032", "NX-D-033", "NX-D-037", "NX-D-038", "NX-D-040"],
     ["CloudTrail records", "policy documents before/after", "principal authentication context"],
     ["Diff effective permissions", "Find the authenticating session", "List actions after the change"],
     ["SOAR-16 access key deactivation", "revert policy via IaC (manual, approved)"], "cloud",
     "Cloud account takeover."),
    ("IR-12", "Suspected compromised cloud access key", ["NX-D-034", "NX-D-035", "NX-D-036", "NX-D-039", "NX-J-093"],
     ["key usage history", "source IPs", "API calls made with the key"],
     ["Identify where the key is stored", "Scope actions taken", "Plan rotation"], ["SOAR-16 access key deactivation"],
     "cloud", "Unauthorized API use, data access, resource abuse."),
    ("IR-13", "Unexpected cloud public exposure", ["NX-E-041", "NX-E-042", "NX-E-043", "NX-E-045", "NX-E-046", "NX-E-048", "NX-E-049", "NX-E-050", "NX-J-097"],
     ["resource configuration before/after", "access logs during exposure", "actor"],
     ["Determine exposure window", "Check access logs for external reads"], ["SOAR-17 exposure remediation"], "cloud",
     "Data exposure and regulatory impact."),
    ("IR-14", "Cloud logging interruption", ["NX-E-044", "NX-E-047"],
     ["trail status", "actor session", "alternative logs for the gap"],
     ["Re-enable logging", "Reconstruct the gap", "Investigate actor"], ["re-enable logging (manual, approved)"], "cloud",
     "Loss of audit trail."),
    ("IR-15", "Unauthorized Kubernetes workload", ["NX-F-051", "NX-F-052", "NX-F-053", "NX-F-057"],
     ["admission/audit records", "image provenance", "RBAC of requester"],
     ["Verify image source", "Check whether workload was admitted", "Review requester's RBAC"],
     ["SOAR-18 workload isolation"], "kubernetes", "Cluster/node compromise."),
    ("IR-16", "Container runtime security event", ["NX-F-054", "NX-F-055", "NX-F-056", "NX-F-058", "NX-F-059", "NX-J-099"],
     ["runtime sensor events", "process tree in container", "network flows of the pod"],
     ["Confirm process is outside baseline", "Check service-account usage", "Scope to other pods"],
     ["SOAR-18 workload isolation"], "kubernetes", "Workload compromise; secret theft."),
    ("IR-17", "Suspicious API activity", ["NX-G-061", "NX-G-062", "NX-G-063", "NX-G-064", "NX-G-065", "NX-G-067", "NX-G-068", "NX-G-069", "NX-J-098"],
     ["gateway logs", "application audit events", "client identity"],
     ["Identify targeted routes", "Check for successful unauthorized responses"], ["SOAR-11 session revocation", "SOAR-14 block client"],
     "application", "Data access across tenants."),
    ("IR-18", "Suspected sensitive-data exposure", ["NX-G-070", "NX-H-071", "NX-H-072", "NX-H-073", "NX-H-074", "NX-H-075", "NX-H-076", "NX-H-077", "NX-H-078", "NX-H-079"],
     ["data access logs", "dataset classification", "destination of transfers"],
     ["Quantify data accessed", "Determine whether it left the organisation", "Engage privacy/legal"],
     ["SOAR-12 account suspension", "SOAR-14 destination block"], "data", "Regulatory notification may be required."),
    ("IR-19", "Critical vulnerability with related security observations", ["NX-J-095", "NX-I-090"],
     ["finding record", "related detections on the asset", "exposure"],
     ["Assess whether observations relate to the vulnerable component", "Do not assume exploitation"],
     ["SOAR-09 endpoint containment", "emergency patching (approved change)"], "vulnerability", "Exploitation risk."),
    ("IR-20", "Failed automated containment or recovery", ["NX-I-085", "NX-I-087", "NX-I-088", "NX-I-089"],
     ["response job log", "observed vs expected state", "rollback record"],
     ["Determine actual target state", "Decide manual containment", "Record lessons learned"],
     ["SOAR-21 rollback/escalation", "manual containment by incident commander"], "response",
     "Containment may be incomplete."),
]


def build(pb: tuple) -> dict:
    pid, title, rules, evidence, steps, containment, domain, impact = pb
    return {
        "id": pid, "title": title, "version": 1, "domain": domain,
        "1_trigger_criteria": {"rules": rules, "also": "Analyst escalation or hunt finding in the same domain."},
        "2_initial_triage": ["Confirm alert is not a known false positive or suppressed change",
                             "Check asset criticality and identity privilege (SOAR-01/03)",
                             "Review risk score explanation", "Assign owner (SOAR-07)"],
        "3_required_evidence": evidence + ["alert bundle hashed by SOAR-19"],
        "4_investigation_steps": steps,
        "5_severity_classification": {"critical": "privileged identity, critical asset, confirmed data access, or correlated J-rule",
                                      "high": "confirmed malicious activity on non-critical asset",
                                      "medium": "suspicious, unconfirmed", "low": "policy deviation without malicious indicators"},
        "6_business_impact": impact,
        "7_containment_options": containment,
        "8_required_approval": "Independent approver (role 'approver', not the requester); approval expires after 30 minutes. "
                               "Indicator-based justification requires an active indicator with confidence >= 80.",
        "9_remediation": f"Remove the root cause in the {domain} domain via approved change; update baselines/allowlists only with justification.",
        "10_recovery": "Reverse temporary containment (inverse operation) once remediation is verified; restore service.",
        "11_independent_verification": "SOAR-20 re-observes target state through an independent read path; a different analyst signs off.",
        "12_escalation_criteria": ["Response job ends rolled_back/escalated", "Scope includes privileged identities or critical assets",
                                   "Evidence of data leaving the organisation", "Approval not obtainable within SLA"],
        "13_evidence_preservation": "Collect via evidence service (SHA-256, write-once storage, chain of custody); verify hashes before export.",
        "14_closure_criteria": ["disposition recorded", ">=1 evidence record", "verification passed (true positive)",
                                "or authorized escalated closure by administrator with justification"],
        "15_post_incident_review": ["timeline review", "detection gaps", "SOAR-22 hardening recommendations (proposed, not auto-applied)",
                                    "rule tuning notes"],
        "verification_class": "SIMULATED",
    }


def main() -> int:
    out = ROOT / "playbooks"
    out.mkdir(exist_ok=True)
    for pb in PB:
        (out / f"{pb[0]}.yaml").write_text(yaml.safe_dump(build(pb), sort_keys=False, width=110))
    print(f"wrote {len(PB)} playbooks")
    return 0


if __name__ == "__main__":
    sys.exit(main())

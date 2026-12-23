"""Deterministic fictional enterprise ("Northwind Meridian Corp") — every asset here is MODELED, not deployed."""
from __future__ import annotations

import random

DEPARTMENTS = ["Engineering", "Information Technology", "Security Operations", "Human Resources", "Finance",
               "Customer Support", "Operations"]
ZONES = {"corp": "10.10", "server": "10.20", "dmz": "10.30", "mgmt": "10.40", "k8s": "10.50", "vpn": "10.60"}
APPROVED_FLOWS = [("corp", "server"), ("corp", "dmz"), ("corp", "internet"), ("vpn", "corp"), ("vpn", "server"), ("vpn", "internet"), ("vpn", "dmz"),
                  ("server", "server"), ("server", "internet"), ("dmz", "server"), ("dmz", "internet"),
                  ("k8s", "server"), ("k8s", "internet"), ("k8s", "k8s"), ("corp", "corp"), ("internet", "dmz"),
                  ("mgmt", "corp"), ("mgmt", "server"), ("mgmt", "dmz"), ("mgmt", "k8s"), ("mgmt", "mgmt"),
                  ("corp", "mgmt"), ("server", "mgmt"), ("k8s", "mgmt"), ("dmz", "mgmt")]
FIRST = ["alice", "bruno", "chen", "dana", "emeka", "fatima", "gita", "hiro", "ines", "jamal", "kofi", "lena",
         "mateo", "nadia", "omar", "priya", "quinn", "rosa", "sven", "tara", "umar", "vera", "wen", "ximena",
         "yusuf", "zoe", "arjun", "bea", "carl", "dev", "elif", "farid", "greta", "hana"]
LAST = ["ng", "silva", "wei", "ortiz", "obi", "khan", "rao", "sato", "costa", "reed", "mensah", "berg", "lopez",
        "aziz", "farah", "iyer", "hart", "diaz", "lund", "bose", "ali", "kral", "liu", "vega", "demir", "fox",
        "menon", "lam", "jung", "patel", "kaya", "nasr", "holm", "mori"]
APPS = [("hr-portal", "Human Resources", "high"), ("finance-ledger", "Finance", "critical"),
        ("support-desk", "Customer Support", "medium"), ("eng-wiki", "Engineering", "low")]
APPROVED_PROCESSES = ["explorer.exe", "chrome.exe", "msedge.exe", "outlook.exe", "teams.exe", "winword.exe",
                      "excel.exe", "code.exe", "svchost.exe", "onedrive.exe", "slack.exe", "notepad.exe",
                      "python", "java", "nginx", "postgres", "sshd", "bash", "cron", "node", "systemd",
                      "rsyslogd", "backup-agent", "wazuh-agent", "osqueryd", "gunicorn"]
APPROVED_IMAGES = ["registry.nwm.local/payments-api:2.4.1", "registry.nwm.local/web-frontend:5.0.3",
                   "registry.nwm.local/orders-worker:1.9.0", "registry.nwm.local/auth-svc:3.2.2",
                   "registry.nwm.local/metrics-agent:0.18.0", "registry.nwm.local/falco:0.39.2"]
APPROVED_DOMAINS = ["nwm.local", "microsoft.com", "office365.com", "github.com", "pypi.org", "slack.com",
                    "amazonaws.com", "google.com", "ubuntu.com", "npmjs.org", "zoom.us", "salesforce.com"]


def _ip(zone: str, n: int) -> str:
    return f"{ZONES[zone]}.{n // 250}.{n % 250 + 1}"


def build_inventory(seed: int = 7) -> dict:
    rng = random.Random(seed)
    assets: list[dict] = []
    identities: list[dict] = []
    # ---- employees
    for i in range(34):
        dept = DEPARTMENTS[i % len(DEPARTMENTS)]
        uname = f"{FIRST[i]}.{LAST[i]}"
        identities.append({"user_id": uname, "display_name": f"{FIRST[i].title()} {LAST[i].title()}", "department": dept,
                           "identity_type": "employee", "privileged": False, "status": "active",
                           "mfa": True, "work_hours": [7, 19] if dept != "Operations" else [0, 24]})
    for i, uname in enumerate(["adm.kofi", "adm.lena", "adm.omar", "adm.priya", "adm.sven", "adm.tara"]):
        identities.append({"user_id": uname, "display_name": uname, "department": "Information Technology"
                           if i < 4 else "Security Operations", "identity_type": "privileged", "privileged": True,
                           "status": "active", "mfa": True, "work_hours": [6, 21]})
    for uname, dept in [("svc-backup", "Information Technology"), ("svc-deploy", "Engineering"),
                        ("svc-reporting", "Finance"), ("svc-etl", "Engineering")]:
        identities.append({"user_id": uname, "display_name": uname, "department": dept, "identity_type": "service",
                           "privileged": uname == "svc-deploy", "status": "active", "mfa": False, "work_hours": [0, 24],
                           "interactive_allowed": False})
    identities.append({"user_id": "former.employee", "display_name": "Former Employee", "department": "Finance",
                       "identity_type": "employee", "privileged": False, "status": "disabled", "mfa": True,
                       "work_hours": [7, 19]})
    # cloud identities
    for uname, priv in [("ci-deployer", True), ("data-pipeline", False), ("audit-reader", False),
                        ("billing-bot", False)]:
        identities.append({"user_id": uname, "display_name": uname, "department": "Engineering",
                           "identity_type": "cloud_iam", "privileged": priv, "status": "active", "mfa": False,
                           "work_hours": [0, 24]})
    employees = [x for x in identities if x["identity_type"] == "employee" and x["status"] == "active"]

    # ---- windows endpoints (corp)
    for i in range(12):
        owner = employees[i * 2]
        assets.append(_asset(f"WS-{owner['department'][:3].upper()}-{i + 1:02d}", "workstation", "windows 11",
                             "corp", _ip("corp", i + 10), owner["user_id"], owner["department"],
                             rng.choice(["medium", "low", "medium"]), "internal", [owner["user_id"]]))
    # ---- linux servers
    servers = [("srv-app-01", "server", "high"), ("srv-app-02", "server", "high"), ("srv-db-01", "server", "critical"),
               ("srv-db-02", "server", "critical"), ("srv-file-01", "server", "high"), ("srv-backup-01", "server", "high"),
               ("srv-ldap-01", "server", "critical"), ("srv-log-01", "server", "high"), ("srv-web-01", "dmz", "high"),
               ("srv-web-02", "dmz", "high"), ("jump-01", "mgmt", "critical"), ("srv-build-01", "server", "medium")]
    for i, (h, zone, crit) in enumerate(servers):
        exposure = "internet" if zone == "dmz" else "internal"
        assets.append(_asset(h, "server", "ubuntu 24.04", zone, _ip(zone, i + 10), "adm.kofi",
                             "Information Technology" if "db" not in h else "Finance", crit, exposure, ["svc-backup"]))
    # domain controller (windows server)
    assets.append(_asset("DC-01", "domain_controller", "windows server 2022", "server", _ip("server", 100),
                         "adm.lena", "Information Technology", "critical", "internal", ["adm.lena", "adm.kofi"]))
    # honeypot + network devices
    assets.append(_asset("hp-ssh-01", "honeypot", "cowrie", "dmz", _ip("dmz", 200), "adm.sven",
                         "Security Operations", "low", "internet", []))
    assets.append(_asset("fw-edge-01", "network_device", "pfsense", "mgmt", _ip("mgmt", 1), "adm.omar",
                         "Information Technology", "critical", "internet", []))
    assets.append(_asset("vpn-gw-01", "network_device", "openvpn", "dmz", _ip("dmz", 2), "adm.omar",
                         "Information Technology", "high", "internet", []))
    # ---- cloud resources
    cloud = [("s3://nwm-finance-reports", "s3_bucket", "critical"), ("s3://nwm-hr-docs", "s3_bucket", "critical"),
             ("s3://nwm-public-site", "s3_bucket", "low"), ("s3://nwm-backups", "s3_bucket", "critical"),
             ("s3://nwm-logs", "s3_bucket", "high"), ("i-0a11payments", "ec2_instance", "high"),
             ("i-0b22reporting", "ec2_instance", "medium"), ("i-0c33bastion", "ec2_instance", "critical"),
             ("sg-0web", "security_group", "high"), ("sg-0db", "security_group", "critical"),
             ("sg-0bastion", "security_group", "critical"), ("role/DeployRole", "iam_role", "critical"),
             ("role/ReadOnlyAudit", "iam_role", "medium"), ("role/DataPipelineRole", "iam_role", "high"),
             ("trail/org-trail", "cloudtrail", "critical"), ("kms/finance-key", "kms_key", "critical"),
             ("kms/backup-key", "kms_key", "critical"), ("backup/daily-plan", "backup_plan", "high"),
             ("rds/ledger-db", "rds_instance", "critical"), ("lambda/report-gen", "lambda", "medium"),
             ("logs/app-retention", "log_group", "high"), ("eks/prod-cluster", "eks_cluster", "critical")]
    for rid, rtype, crit in cloud:
        a = _asset(rid, rtype, "aws", "cloud", None, "adm.priya", "Engineering", crit,
                   "internet" if rid == "s3://nwm-public-site" else "internal", ["ci-deployer"])
        a.update(cloud_provider="aws", cloud_account="111122223333", cloud_region="us-east-1", modeled=True)
        assets.append(a)
    # ---- kubernetes workloads
    for i, img in enumerate(APPROVED_IMAGES):
        name = img.split("/")[-1].split(":")[0]
        ns = "security" if name == "falco" else "monitoring" if name == "metrics-agent" else "prod"
        a = _asset(f"{name}", "k8s_workload", "linux container", "k8s", _ip("k8s", i + 10), "adm.priya",
                   "Engineering", "critical" if name in ("payments-api", "auth-svc") else "high", "internal",
                   [f"system:serviceaccount:{ns}:{name}"])
        a.update(kubernetes_namespace=ns, container_image=img)
        assets.append(a)
    # ---- applications
    for app_id, dept, crit in APPS:
        assets.append(_asset(app_id, "application", "web", "server", None, "adm.kofi", dept, crit, "internal", []))

    # one asset with degraded monitoring to exercise "missing telemetry reduces confidence"
    for a in assets:
        if a["hostname"] == "srv-build-01":
            a["monitoring_status"] = "degraded"

    hosts = {a["hostname"]: a for a in assets}
    for a in assets:  # associate identities with their workstations
        for uid in a["associated_identities"]:
            for ident in identities:
                if ident["user_id"] == uid:
                    ident.setdefault("assets", []).append(a["asset_id"])
    refs = {
        "approved_processes": APPROVED_PROCESSES,
        "suspicious_parent_child": [["winword.exe", "powershell.exe"], ["excel.exe", "cmd.exe"],
                                    ["outlook.exe", "powershell.exe"], ["winword.exe", "cmd.exe"],
                                    ["nginx", "bash"], ["java", "sh"], ["postgres", "bash"]],
        "admin_groups": ["Domain Admins", "Enterprise Admins", "Administrators", "sudo", "wheel", "Schema Admins"],
        "approved_admins": [i["user_id"] for i in identities if i["identity_type"] == "privileged"] + ["svc-deploy"],
        "approved_regions": ["us-east-1", "us-west-2"],
        "approved_images": APPROVED_IMAGES,
        "approved_domains": APPROVED_DOMAINS,
        "admin_ports": [22, 3389, 5985, 5986, 23],
        "admin_source_zones": ["mgmt"],
        "approved_flows": [list(f) for f in APPROVED_FLOWS],
        "sensitive_tables": ["payroll", "customer_pii", "card_tokens", "salary_bands"],
        "canary_files": ["/srv/finance/Q4_board_salaries_FINAL.xlsx", "C:\\Shares\\HR\\passwords_backup.docx",
                         "s3://nwm-hr-docs/canary/employee_ssn_export.csv"],
        "protected_documents": ["/srv/finance/", "/srv/hr/", "s3://nwm-hr-docs/"],
        "approved_changes": ["CHG-1001", "CHG-1002", "CHG-1003", "CHG-1004", "CHG-1005", "CHG-1006", "CHG-1007",
                             "CHG-1008", "CHG-1009", "CHG-1010"],
        "dormant_access_keys": ["AKIAEXAMPLEDORMANT01", "AKIAEXAMPLEDORMANT02"],
        "approved_accounts": ["111122223333", "444455556666"],
        "service_accounts": [i["user_id"] for i in identities if i["identity_type"] == "service"],
        "cloud_service_identities": ["data-pipeline", "billing-bot", "audit-reader"],
        "privileged_cloud_actions": ["CreateUser", "AttachUserPolicy", "AttachRolePolicy", "PutRolePolicy",
                                     "CreateAccessKey", "UpdateAssumeRolePolicy", "PutUserPolicy"],
        "approved_transfer_destinations": ["s3://nwm-backups", "sftp.partner-payroll.example", "s3://nwm-finance-reports"],
        "admin_routes": ["/admin", "/admin/users", "/admin/config", "/api/v1/admin/export"],
        "security_namespaces": ["security", "kube-system"],
        "approved_vpn_geos": ["US", "CA"],
        "cloud_provisioners": ["ci-deployer"],
        "k8s_admins": ["adm.priya", "system:serviceaccount:kube-system:argocd"],
        "k8s_secret_readers": ["system:serviceaccount:kube-system:argocd", "system:serviceaccount:prod:auth-svc",
                               "system:serviceaccount:prod:payments-api"],
        "db_table_readers": ["svc-reporting", "svc-etl", "adm.kofi"],
        "workload_processes": {"payments-api": ["java"], "web-frontend": ["node", "nginx"], "orders-worker": ["python"],
                               "auth-svc": ["gunicorn", "python"], "metrics-agent": ["metrics-agent"], "falco": ["falco"]},
        "service_routes": {"svc-reporting": ["/api/v1/reports", "/api/v1/ledger/summary"],
                           "svc-etl": ["/api/v1/export/batch", "/api/v1/ledger/summary"],
                           "svc-backup": ["/api/v1/backup"], "svc-deploy": ["/api/v1/deployments"]},
        "workload_ports": {"payments-api": [5432, 443, 8080], "web-frontend": [8080, 443], "orders-worker": [5432, 9092],
                           "auth-svc": [389, 443], "metrics-agent": [9090, 443], "falco": [443]},
    }
    baselines = {
        "user_sources": {},  # filled from workstation IPs + VPN pool address
        "user_hours": {i["user_id"]: i["work_hours"] for i in identities},
        "user_departments": {i["user_id"]: i["department"] for i in identities},
    }
    vpn_n = 1
    for ident in identities:
        srcs = []
        for a in assets:
            if ident["user_id"] in a["associated_identities"] and a.get("ip_address"):
                srcs.append(a["ip_address"])
        srcs.append(_ip("vpn", vpn_n))
        vpn_n += 1
        if ident["identity_type"] == "privileged":
            srcs.append(hosts["jump-01"]["ip_address"])
        baselines["user_sources"][ident["user_id"]] = srcs
    return {"organization": "Northwind Meridian Corp (fictional)", "assets": assets, "identities": identities,
            "refs": refs, "baselines": baselines, "zones": ZONES, "classification": "SIMULATED"}


def _asset(host: str, atype: str, os_: str, zone: str, ip: str | None, owner: str, dept: str, crit: str,
           exposure: str, idents: list[str]) -> dict:
    return {"asset_id": f"AST-{abs(hash_str(host)) % 10**6:06d}", "hostname": host, "asset_type": atype,
            "operating_system": os_, "network_zone": zone, "ip_address": ip, "business_owner": owner,
            "department": dept, "criticality": crit, "exposure": exposure, "monitoring_status": "monitored",
            "known_vulnerabilities": [], "associated_identities": idents,
            "security_configuration": {"edr": atype in ("workstation", "server", "domain_controller"),
                                       "disk_encryption": atype == "workstation", "baseline": "CIS-L1"},
            "current_incident_status": "none", "environment": "simulation", "modeled": True}


def hash_str(s: str) -> int:
    """Deterministic (process-independent) string hash."""
    h = 2166136261
    for ch in s.encode():
        h = ((h ^ ch) * 16777619) & 0xFFFFFFFF
    return h

"""Deterministic enterprise security simulation.

Produces ingestion envelopes (native raw formats) for benign activity, 42 controlled scenarios and 50
hard-benign sequences. Ground-truth labels are returned SEPARATELY and are never part of detection input.
Variant "dev" uses canonical parameters (used while writing/tuning rules); variant "heldout" uses a different
seed, different users/hosts, randomised counts/timing, delivery disorder and a minority of deliberately
evasive parameterisations, and was not used for tuning.
"""
from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass, field

from backend.common.util import iso, parse_time
from lab.simulator.inventory import APPROVED_DOMAINS, APPROVED_IMAGES, build_inventory
from lab.simulator.raw import Raw, event_id_of

START = parse_time("2026-11-02T00:00:00Z")
HOURS = 40


@dataclass
class Scenario:
    sid: str
    category: str
    title: str
    expected_rules: list[str]
    envelopes: list[dict] = field(default_factory=list)
    onset: float = 0.0
    response: dict | None = None  # response exercise to run after detection
    evasive: bool = False
    params: dict = field(default_factory=dict)


class Sim:
    def __init__(self, seed: int, variant: str):
        self.rng = random.Random(seed)
        self.variant = variant
        self.inv = build_inventory()
        self.raw = Raw()
        self.assets = self.inv["assets"]
        self.hosts = {a["hostname"]: a for a in self.assets}
        self.idents = {i["user_id"]: i for i in self.inv["identities"]}
        self.ws = [a for a in self.assets if a["asset_type"] == "workstation"]
        self.ws_owner = {a["associated_identities"][0]: a for a in self.ws}
        self.employees = [i["user_id"] for i in self.inv["identities"] if i["identity_type"] == "employee" and i["status"] == "active"]
        self.admins = [i["user_id"] for i in self.inv["identities"] if i["identity_type"] == "privileged"]
        self.servers = [a for a in self.assets if a["asset_type"] == "server"]
        self.base_src = self.inv["baselines"]["user_sources"]

    # ---------------------------------------------------------------- helpers
    def j(self, t: float, spread: float = 1.0) -> float:
        return t + self.rng.uniform(0, spread)

    def src_of(self, user: str) -> str:
        return self.base_src[user][0]

    def pick(self, seq, k=1):
        return self.rng.sample(list(seq), k) if k > 1 else self.rng.choice(list(seq))

    def heldout(self) -> bool:
        return self.variant == "heldout"

    # ---------------------------------------------------------------- benign baseline
    def benign(self) -> list[dict]:
        R, out = self.raw, []
        end = START + HOURS * 3600
        monitored = [a for a in self.assets if a["asset_type"] in ("workstation", "server", "domain_controller")]
        # heartbeats every 300s +/- jitter for edr + log_forwarder; runtime sensor on falco
        for a in monitored:
            off = self.rng.uniform(0, 300)
            t = START + off
            while t < end:
                for sensor in ("edr", "log_forwarder"):
                    out.append(R.nexus(self.j(t, 20), "telemetry", "heartbeat", hostname=a["hostname"],
                                       asset_id=a["asset_id"], attributes={"sensor": sensor}))
                t += 300
        t = START + 30
        while t < end:
            out.append(R.nexus(self.j(t, 20), "telemetry", "heartbeat", hostname="falco",
                               asset_id=self.hosts["falco"]["asset_id"], attributes={"sensor": "runtime"}))
            t += 300
        apps = {"Human Resources": "hr-portal", "Finance": "finance-ledger", "Customer Support": "support-desk"}
        for day_start in (START, START + 86400):
            for user in self.employees:
                ident = self.idents[user]
                h0, h1 = ident["work_hours"]
                if day_start + h0 * 3600 >= end:
                    continue
                login = day_start + (h0 + 1 + self.rng.random() * 2) * 3600
                if login >= end:
                    continue
                src = self.src_of(user)
                ws = self.ws_owner.get(user)
                comp = ws["hostname"] if ws else "DC-01"
                if self.rng.random() < 0.15:  # typo
                    out.append(R.logon(self.j(login - 30), "DC-01", user, src, ok=False))
                out.append(R.logon(login, "DC-01", user, src, ok=True))
                if not ws:
                    out.append(R.vpn(self.j(login - 60), user, src, "US"))
                # workday activity
                for _ in range(self.rng.randint(8, 14)):
                    t = login + self.rng.uniform(300, (h1 - h0 - 2) * 3600 if h1 - h0 < 24 else 8 * 3600)
                    if t >= end:
                        continue
                    if ws:
                        img = self.pick(["chrome.exe", "outlook.exe", "teams.exe", "winword.exe", "excel.exe", "code.exe",
                                         "slack.exe", "onedrive.exe"])
                        out.append(R.sysmon_proc(t, comp, user, f"C:\\Program Files\\App\\{img}", "C:\\Windows\\explorer.exe"))
                    d = self.pick(APPROVED_DOMAINS)
                    out.append(R.zdns(self.j(t, 5), src, f"{self.pick(['www', 'api', 'login', 'cdn'])}.{d}"))
                    out.append(R.zconn(self.j(t, 5), src, f"52.{self.rng.randint(0, 255)}.{self.rng.randint(0, 255)}.10", 443,
                                       nbytes=self.rng.randint(500, 90000)))
                    if self.rng.random() < 0.4:
                        out.append(R.zconn(self.j(t, 5), src, self.pick(["10.20.0.11", "10.20.0.12", "10.20.0.15"]),
                                           self.pick([443, 445]), nbytes=self.rng.randint(500, 9000)))
                    app = apps.get(ident["department"], "eng-wiki")
                    route = {"hr-portal": "/api/v1/payroll/2026-11", "finance-ledger": "/api/v1/ledger/accounts",
                             "support-desk": "/api/v1/tickets", "eng-wiki": "/api/v1/pages"}[app]
                    out.append(R.app(self.j(t, 5), app, route, user, src, status=self.pick([200, 200, 200, 304, 404])))
                    if ident["department"] in ("Human Resources", "Finance") and self.rng.random() < 0.5:
                        share = "/srv/hr/" if ident["department"] == "Human Resources" else "/srv/finance/"
                        out.append(R.nexus(self.j(t, 5), "data", "access", action="read", user_id=user,
                                           file_path=f"{share}doc{self.rng.randint(1, 400)}.xlsx"))
                    elif self.rng.random() < 0.3:
                        out.append(R.nexus(self.j(t, 5), "data", "access", action="read", user_id=user,
                                           file_path=f"/srv/eng/share/file{self.rng.randint(1, 900)}.md"))
            # admins via jump host
            for adm in self.admins:
                t = day_start + 9.5 * 3600 + self.rng.uniform(0, 3600)
                if t >= end:
                    continue
                out.append(R.logon(t, "DC-01", adm, "10.40.0.21", ok=True))
                for s in self.rng.sample(self.servers, 3):
                    tt = self.j(t + 120, 600)
                    out.append(R.linux(tt, s["hostname"], "sshd", f"Accepted publickey for {adm} from 10.40.0.21 port 51022 ssh2"))
                    out.append(R.zconn(tt - 1, "10.40.0.21", s["ip_address"], 22))
            # service accounts & servers
            for h in range(0, 24):
                t = day_start + h * 3600
                if t >= end:
                    break
                for _ in range(self.rng.randint(3, 6)):
                    out.append(R.app(self.j(t, 3500), "finance-ledger", "/api/v1/reports", "svc-reporting", "10.20.0.12"))
                for _ in range(self.rng.randint(10, 20)):
                    out.append(R.nexus(self.j(t, 3500), "data", "access", action="read", user_id="svc-etl",
                                       attributes={"table": "orders"}))
                if h == 2:
                    for _ in range(40):
                        out.append(R.nexus(self.j(t, 1800), "data", "access", action="read", user_id="svc-backup",
                                           file_path=f"s3://nwm-backups/ledger/{self.rng.randint(1, 999)}.dump"))
                # server egress and app tier traffic
                for s in self.servers[:6]:
                    out.append(R.zconn(self.j(t, 3500), s["ip_address"], "10.20.0.13", 5432))
                    out.append(R.zconn(self.j(t, 3500), s["ip_address"], f"52.20.{self.rng.randint(0, 255)}.10", 443))
                for w, ports in self.inv["refs"]["workload_ports"].items():
                    out.append(R.zconn(self.j(t, 3500), self.hosts[w]["ip_address"], "10.20.0.13", ports[0]))
                # cloud background
                out.append(R.ct(self.j(t, 3500), "GetObject", "data-pipeline", ip="10.50.0.13",
                                params={"bucketName": "nwm-finance-reports"}, source="s3.amazonaws.com"))
                out.append(R.ct(self.j(t, 3500), "DescribeInstances", "audit-reader", ip="10.40.0.21",
                                source="ec2.amazonaws.com"))
                out.append(R.ct(self.j(t, 3500), "GetCostAndUsage", "billing-bot", ip="10.20.0.12", key="AKIAEXAMPLEACTIVE001",
                                source="ce.amazonaws.com"))
                # kubernetes background
                out.append(R.k8s(self.j(t, 3500), "get", "secrets", "prod", "db-creds", "system:serviceaccount:prod:auth-svc"))
                out.append(R.k8s(self.j(t, 3500), "list", "pods", "prod", "", "adm.priya"))
                out.append(R.tetragon(self.j(t, 3500), "prod", "payments-api", "/usr/bin/java", "/sbin/tini", APPROVED_IMAGES[0]))
                # honeypot background noise from the internet
                if self.rng.random() < 0.5:
                    out.append(R.cowrie(self.j(t, 3500), f"203.0.113.{self.rng.randint(150, 250)}", "root"))
            # pipeline deployments with approved images + IAM via provisioner
            t = day_start + 14 * 3600
            if t < end:
                for img in APPROVED_IMAGES[:4]:
                    name = img.split("/")[-1].split(":")[0]
                    out.append(R.k8s(self.j(t, 600), "patch", "deployments", "prod", name,
                                     "system:serviceaccount:kube-system:argocd", images=[img]))
                out.append(R.ct(self.j(t, 600), "AttachRolePolicy", "ci-deployer", ip="10.20.0.22",
                                params={"roleName": "DataPipelineRole", "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"}))
                out.append(R.ct(self.j(t, 600), "RunInstances", "ci-deployer", ip="10.20.0.22", source="ec2.amazonaws.com"))
                out.append(R.ct(self.j(t, 600), "ConsoleLogin", "adm.priya", ip=self.src_of("adm.priya"),
                                source="signin.amazonaws.com"))
        return out

    # ---------------------------------------------------------------- scenarios
    def scenarios(self) -> list[Scenario]:
        S: list[Scenario] = []
        R = self.raw
        H = self.heldout()
        rng = self.rng
        day = START + 86400  # scenarios on the second (partial) day, business hours mostly
        slot = [day + 8 * 3600]

        def at() -> float:
            slot[0] += (rng.uniform(380, 520) if H else 420)
            return slot[0]

        def emp(default: str) -> str:
            return rng.choice(self.employees) if H else default

        def ws_emp(default: str) -> str:
            return rng.choice(list(self.ws_owner)) if H else default

        def add(sid, cat, title, rules, envs, onset, **kw):
            S.append(Scenario(sid, cat, title, rules, envs, onset, **kw))

        # ---------------- Identity (8)
        t = at(); u = ws_emp("chen.wei"); n = rng.randint(5, 9) if H else 6
        slow = H and rng.random() < 0.35
        gap = 95 if slow else 20
        add("SCN-01", "identity", "Authentication failure threshold", ["NX-A-001"],
            [R.logon(t + i * gap, "DC-01", u, self.src_of(u), ok=False) for i in range(n)], t, evasive=slow,
            params={"user": u, "failures": n, "spacing_s": gap})
        t = at(); src = f"203.0.113.{rng.randint(10, 99)}" if H else "203.0.113.21"
        users = rng.sample(self.employees, rng.randint(6, 10)) if H else self.employees[:7]
        add("SCN-02", "identity", "Failures distributed across test identities", ["NX-A-002"],
            [R.linux(t + i * 15, "srv-web-01", "sshd", f"Failed password for {x} from {src} port {40000 + i} ssh2")
             for i, x in enumerate(users)], t, params={"source": src, "accounts": len(users)})
        t = at(); u = emp("bruno.silva"); src = f"198.51.100.{rng.randint(100, 140)}" if H else "198.51.100.120"
        envs = [R.logon(t + i * 12, "DC-01", u, src, ok=False) for i in range(5 + (rng.randint(0, 3) if H else 0))]
        envs.append(R.logon(t + 200, "DC-01", u, src, ok=True))
        add("SCN-03", "identity", "Failure burst followed by successful authentication", ["NX-A-003", "NX-A-001", "NX-A-008"],
            envs, t, params={"user": u, "source": src})
        t = at()
        add("SCN-04", "identity", "Disabled test account access denied", ["NX-A-004"],
            [R.logon(t, "DC-01", "former.employee", "10.10.0.30", ok=False, disabled=True)], t)
        t = at(); u = emp("dana.ortiz"); actor = emp("emeka.obi")
        add("SCN-05", "identity", "Unapproved privileged membership detected", ["NX-A-005"],
            [R.win(4728, t, "DC-01", MemberName=u, TargetUserName=u, SubjectUserName=actor, GroupName="Domain Admins")], t,
            params={"member": u})
        t = at(); u = emp("fatima.khan"); src = f"192.0.2.{rng.randint(10, 250)}" if H else "192.0.2.55"
        add("SCN-06", "identity", "Unexpected authentication source detected", ["NX-A-008"],
            [R.logon(t, "DC-01", u, src, ok=True)], t, params={"user": u, "source": src})
        t = at(); u = emp("gita.rao")
        srcs = [self.src_of(u), "198.51.100.140", "192.0.2.201"]
        add("SCN-07", "identity", "Concurrent session anomaly identified", ["NX-A-009"],
            [R.logon(t + i * 40, "DC-01", u, s, ok=True) for i, s in enumerate(srcs)], t)
        t = at(); u = emp("hiro.sato")
        add("SCN-08", "identity", "Expired privileged access grant detected", ["NX-A-011"],
            [R.nexus(t, "iam", "grant_expired_active", action="access_review", user_id=u,
                     attributes={"group": "Domain Admins", "expired_at": iso(t - 86400 * 3)})], t)
        # ---------------- Endpoint (8)
        t = at(); u = ws_emp("ines.costa"); host = self.ws_owner[u]["hostname"]
        add("SCN-09", "endpoint", "Unapproved benign test process observed", ["NX-B-011"],
            [R.sysmon_proc(t, host, u, "C:\\Tools\\nexus-benign-test.exe", "C:\\Windows\\explorer.exe")], t)
        t = at(); u = ws_emp("kofi.mensah"); host = self.ws_owner[u]["hostname"]
        add("SCN-10", "endpoint", "Synthetic unusual parent-child process event", ["NX-B-012"],
            [R.sysmon_proc(t, host, u, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                           "C:\\Program Files\\Microsoft Office\\winword.exe")], t)
        t = at(); host = rng.choice(["srv-app-01", "srv-app-02", "srv-file-01"]) if H else "srv-file-01"
        add("SCN-11", "endpoint", "Designated test file integrity change", ["NX-B-020"],
            [R.wazuh_fim(t, host, "/opt/nexus-test/designated.conf")], t)
        t = at(); host = "srv-app-02"
        add("SCN-12", "endpoint", "Synthetic unauthorized service modification event", ["NX-B-015"],
            [R.win(7045, t, host, ServiceName="nexus-test-svc", ImagePath="C:\\ProgramData\\nx\\svc.exe")], t)
        t = at(); u = ws_emp("mateo.lopez"); host = self.ws_owner[u]["hostname"]
        add("SCN-13", "endpoint", "Synthetic scheduled-task configuration deviation", ["NX-B-014"],
            [R.win(4698, t, host, TaskName="\\Microsoft\\Windows\\NexusTestTask", SubjectUserName=u)], t)
        t = at(); host = rng.choice(["srv-app-02", "srv-file-01", "srv-backup-01"]) if H else "srv-backup-01"
        add("SCN-14", "endpoint", "Test security agent heartbeat interruption", ["NX-I-082"],
            [], t, params={"suppress_heartbeats": {"hostname": host, "sensor": "edr", "from": t, "to": t + 2400},
                          "attribution": {"rule_id": "NX-I-082", "group_key": host, "from": t, "to": t + 3600}})
        t = at(); u = ws_emp("omar.farah"); host = self.ws_owner[u]["hostname"]
        add("SCN-15", "endpoint", "Unauthorized test configuration change", ["NX-B-017"],
            [R.sysmon_reg(t, host, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\NexusTestValue")], t)
        t = at(); u = ws_emp("quinn.hart"); host = self.ws_owner[u]["hostname"]
        add("SCN-16", "endpoint", "Endpoint quarantine state transition verified", ["NX-B-012"],
            [R.sysmon_proc(t, host, u, "C:\\Windows\\System32\\cmd.exe", "C:\\Program Files\\Microsoft Office\\excel.exe")], t,
            response={"operation": "isolate_endpoint", "target": host, "release": True})
        # ---------------- Network (6)
        t = at(); src = self.src_of(ws_emp("sven.lund")); n = rng.randint(20, 40) if H else 25
        add("SCN-17", "network", "Repeated denied network connection events", ["NX-C-022"],
            [R.fw(t + i * 6, "deny", src, "10.40.0.21", 22) for i in range(n)], t)
        t = at()
        add("SCN-18", "network", "Cross-zone access denial", ["NX-C-029"],
            [R.fw(t, "deny", "10.30.0.19", "10.10.0.22", 445)], t)
        t = at(); src = self.src_of(ws_emp("umar.ali")); low = H and rng.random() < 0.3
        q = 220 if low else 350
        add("SCN-19", "network", "Synthetic unusual DNS activity", ["NX-C-027", "NX-C-025"],
            [R.zdns(t + i * 0.7, src, f"{rng.getrandbits(48):012x}.tunnel-test.example") for i in range(q)], t,
            evasive=low, params={"queries": q})
        t = at(); src = self.src_of(ws_emp("wen.liu"))
        add("SCN-20", "network", "Synthetic intelligence indicator match", ["NX-C-028"],
            [R.zconn(t, src, "198.51.100.66", 443)], t)
        t = at(); src = self.src_of(ws_emp("alice.ng")); k = 4 if (H and rng.random() < 0.3) else 6
        targets = ["10.20.0.11", "10.20.0.12", "10.20.0.13", "10.20.0.14", "10.20.0.15", "10.20.0.16"][:k]
        add("SCN-21", "network", "Unusual internal connection pattern", ["NX-C-023"],
            [R.zconn(t + i * 30, src, d, 445 if i % 2 else 3389) for i, d in enumerate(targets)], t, evasive=k < 5)
        t = at(); u = emp("arjun.menon"); ip = f"192.0.2.{rng.randint(10, 250)}" if H else "192.0.2.90"
        add("SCN-22", "network", "Unexpected test VPN access", ["NX-C-030"],
            [R.vpn(t, u, ip, rng.choice(["RO", "BR", "VN"]) if H else "RO")], t)
        # ---------------- Cloud (6)
        t = at(); u = emp("carl.jung")
        add("SCN-23", "cloud", "Simulated unauthorized IAM role modification", ["NX-D-032"],
            [R.ct(t, "PutRolePolicy", u, ip=self.src_of(u), params={"roleName": "DeployRole", "policyName": "inline-x"})], t)
        t = at()
        add("SCN-24", "cloud", "Simulated inactive access key usage", ["NX-D-035"],
            [R.ct(t, "ListBuckets", "billing-bot", ip="203.0.113.77", key="AKIAEXAMPLEDORMANT01", source="s3.amazonaws.com")], t)
        t = at(); u = emp("elif.kaya"); b = rng.choice(["nwm-finance-reports", "nwm-hr-docs"]) if H else "nwm-finance-reports"
        add("SCN-25", "cloud", "Simulated cloud resource public exposure", ["NX-E-041"],
            [R.ct(t, "PutBucketAcl", u, ip=self.src_of(u), params={"bucketName": b, "x-amz-acl": ["public-read"]},
                  source="s3.amazonaws.com")], t)
        t = at(); u = emp("greta.holm")
        add("SCN-26", "cloud", "Simulated cloud audit logging interruption", ["NX-E-044"],
            [R.ct(t, "StopLogging", u, ip=self.src_of(u), params={"name": "org-trail"}, source="cloudtrail.amazonaws.com")], t)
        t = at(); u = emp("hana.mori"); via_pipeline = H and rng.random() < 0.3
        add("SCN-27", "cloud", "Simulated unauthorized security group modification", ["NX-E-042"],
            [R.ct(t, "AuthorizeSecurityGroupIngress", "ci-deployer" if via_pipeline else u, ip=self.src_of(u),
                  params={"groupId": "sg-0db", "cidr": "10.10.0.0/16", "port": 5432}, source="ec2.amazonaws.com")], t,
            evasive=via_pipeline, params={"compromised_pipeline_identity": via_pipeline})
        t = at(); u = "data-pipeline"
        add("SCN-28", "cloud", "Simulated unusual cloud API activity", ["NX-D-036"],
            [R.ct(t + i * 25, rng.choice(["ListUsers", "GetAccountAuthorizationDetails", "ListRoles"]), u, ip="10.50.0.13",
                  error="AccessDenied") for i in range(rng.randint(10, 16) if H else 12)], t)
        # ---------------- Kubernetes (5)
        t = at(); u = emp("bea.lam")
        add("SCN-29", "kubernetes", "Unapproved test image admission rejected", ["NX-F-051"],
            [R.k8s(t, "create", "pods", "prod", "nexus-test-unapproved", u, code=403, images=["docker.io/library/busybox:1.36"])], t)
        t = at()
        add("SCN-30", "kubernetes", "Prohibited privileged workload fixture rejected", ["NX-F-052"],
            [R.k8s(t, "create", "pods", "prod", "nexus-test-priv", u, code=403, images=[APPROVED_IMAGES[1]], privileged=True)], t)
        t = at(); pod = rng.choice(["payments-api", "auth-svc"]) if H else "payments-api"
        add("SCN-31", "kubernetes", "Synthetic unexpected workload runtime event", ["NX-F-055"],
            [R.tetragon(t, "prod", pod, "/bin/sh", "/usr/bin/java", APPROVED_IMAGES[0])], t)
        t = at()
        add("SCN-32", "kubernetes", "Unauthorized test service account request denied", ["NX-F-058"],
            [R.k8s(t, "list", "secrets", "prod", "", "system:serviceaccount:prod:orders-worker", code=403)], t)
        t = at()
        add("SCN-33", "kubernetes", "Unexpected workload network communication detected", ["NX-F-059"],
            [R.zconn(t, self.hosts["orders-worker"]["ip_address"], "10.20.0.11", 22)], t)
        # ---------------- Application and data (4)
        t = at(); ip = f"198.51.100.{rng.randint(1, 60)}" if H else "198.51.100.31"; n = (rng.randint(7, 14) if H else 10)
        add("SCN-34", "application", "Repeated unsuccessful API authentication", ["NX-G-061"],
            [R.app(t + i * 8, "hr-portal", "/api/v1/login", rng.choice(self.employees), ip, status=401, method="POST",
                   event="login_failed") for i in range(n)], t, evasive=n < 8, params={"attempts": n})
        t = at(); u = emp("dev.patel")
        add("SCN-35", "application", "Cross-tenant application access denied", ["NX-G-063"],
            [R.app(t + i * 40, "support-desk", f"/api/v1/tenants/t-00{i + 2}/tickets", u, self.src_of(u), status=403,
                   event="cross_tenant_denied", tenant=f"t-00{i + 2}") for i in range(4)], t)
        t = at(); u = emp("farid.nasr")
        add("SCN-36", "data", "Abnormal synthetic document export activity", ["NX-H-074"],
            [R.nexus(t + i * 90, "data", "access", action="export", user_id=u, attributes={"dataset": "customers"})
             for i in range(rng.randint(10, 15) if H else 12)], t)
        t = at(); u = emp("greta.holm")
        add("SCN-37", "data", "Sensitive-data canary event detected", ["NX-H-072"],
            [R.nexus(t, "data", "access", action="read", user_id=u, file_path=rng.choice(sorted(self.inv["refs"]["canary_files"])))], t)
        # ---------------- Multi-source and recovery (5)
        t = at(); u = emp("jamal.reed"); src = f"203.0.113.{rng.randint(100, 140)}" if H else "203.0.113.130"
        envs = [R.logon(t + i * 10, "DC-01", u, src, ok=False) for i in range(6)]
        envs.append(R.logon(t + 90, "DC-01", u, src, ok=True))
        envs.append(R.win(4728, t + 600, "DC-01", MemberName=u, TargetUserName=u, SubjectUserName=u, GroupName="Domain Admins"))
        envs.append(R.app(t + 900, "hr-portal", "/api/v1/payroll/2026-11", u, src))
        envs.append(R.nexus(t + 960, "data", "access", action="read", user_id=u, file_path="/srv/hr/salaries/2026.xlsx"))
        add("SCN-38", "multi_source", "Identity anomaly correlated with privilege change (end-to-end demo)",
            ["NX-J-091", "NX-A-003", "NX-A-005", "NX-A-008"], envs, t,
            response={"operation": "remove_group_member", "target": u, "params": {"group": "Domain Admins"}},
            params={"user": u, "source": src})
        t = at(); u = ws_emp("gita.rao"); host = self.ws_owner[u]["hostname"]; src = self.src_of(u)
        add("SCN-39", "multi_source", "Threat-intelligence match correlated with endpoint evidence",
            ["NX-J-096", "NX-C-028", "NX-B-011"],
            [R.zdns(t, src, "c2-beacon.example"), R.sysmon_proc(t + 60, host, u, "C:\\Users\\Public\\beacon-sim.exe",
                                                                "C:\\Windows\\explorer.exe")], t)
        t = at(); host = "srv-web-01"
        add("SCN-40", "multi_source", "Vulnerability finding correlated with suspicious asset activity",
            ["NX-J-095", "NX-B-020"],
            [R.wazuh_fim(t, host, "/var/www/html/index.php"),
             R.linux(t + 120, host, "sudo", "  www-data : TTY=unknown ; PWD=/var/www ; USER=root ; COMMAND=/usr/bin/id")], t)
        t = at(); u = ws_emp("emeka.obi"); host = self.ws_owner[u]["hostname"]
        add("SCN-41", "multi_source", "Approved containment followed by recovery verification", ["NX-C-028"],
            [R.zconn(t, self.src_of(u), "198.51.100.66", 8443)], t,
            response={"operation": "isolate_endpoint", "target": host, "release": True})
        t = at()
        add("SCN-42", "multi_source", "Response failure followed by safe rollback or escalation", ["NX-D-035"],
            [R.ct(t, "GetCallerIdentity", "billing-bot", ip="203.0.113.78", key="AKIAEXAMPLEDORMANT02",
                  source="sts.amazonaws.com")], t,
            response={"operation": "deactivate_access_key", "target": "AKIAEXAMPLEDORMANT02", "inject": "tamper"})
        return S

    # ---------------------------------------------------------------- hard benign
    def hard_benign(self) -> list[Scenario]:
        R, rng, out = self.raw, self.rng, []
        t0 = START + 86400 + 13.5 * 3600
        templates: list[tuple[str, str, Callable[[float, int], list[dict]], str]] = []

        def travel(t, i):
            u = rng.choice(self.employees)
            return [R.vpn(t, u, f"192.0.2.{100 + i}", "US"), R.logon(t + 30, "DC-01", u, f"192.0.2.{100 + i}")]

        def oncall(t, i):
            u = rng.choice(self.employees)
            night = START + 86400 + 2 * 3600 + i * 60
            return [R.logon(night, "DC-01", u, self.src_of(u))]

        def approved_admin(t, i):
            return [R.win(4720, t, "DC-01", TargetUserName=f"adm.new{i}", SubjectUserName="adm.lena", ChangeId=f"CHG-100{i % 9 + 1}")]

        def approved_service(t, i):
            return [R.win(7045, t, "srv-app-01", ServiceName="backup-agent", ImagePath="C:\\Program Files\\Backup\\agent.exe",
                          ChangeId=f"CHG-100{i % 9 + 1}")]

        def typos(t, i):
            u = rng.choice(self.employees)
            return [R.logon(t + k * 20, "DC-01", u, self.src_of(u), ok=False) for k in range(3)] + \
                   [R.logon(t + 80, "DC-01", u, self.src_of(u))]

        def new_saas(t, i):
            u = rng.choice(list(self.ws_owner))
            return [R.zdns(t, self.src_of(u), f"app.newvendor{i}.example")]

        def jump_admin(t, i):
            a = rng.choice(self.admins)
            s = rng.choice(self.servers)
            return [R.zconn(t, "10.40.0.21", s["ip_address"], 22),
                    R.linux(t + 1, s["hostname"], "sshd", f"Accepted publickey for {a} from 10.40.0.21 port 50122 ssh2")]

        def month_end(t, i):
            u = rng.choice([x for x in self.employees if self.idents[x]["department"] == "Finance"])
            return [R.nexus(t + k * 200, "data", "access", action="export", user_id=u, attributes={"dataset": "ledger"})
                    for k in range(8)]

        def pipeline_iam(t, i):
            return [R.ct(t, "CreateRole", "ci-deployer", ip="10.20.0.22", params={"roleName": f"svc-role-{i}"}),
                    R.ct(t + 30, "AttachRolePolicy", "ci-deployer", ip="10.20.0.22",
                         params={"roleName": f"svc-role-{i}", "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"})]

        def approved_policy(t, i):
            return [R.nexus(t, "configuration", "security_policy_changed", action="modify", user_id="adm.omar",
                            hostname="fw-edge-01", change_id=f"CHG-100{i % 9 + 1}", attributes={"policy": "edge-inbound"})]

        templates = [("HB-TRAVEL", "Employee travelling: VPN + logon from hotel network", travel, "A-008 may fire"),
                     ("HB-ONCALL", "On-call logon outside usual hours", oncall, "A-007 may fire"),
                     ("HB-ADMCREATE", "Approved admin account creation with change id", approved_admin, ""),
                     ("HB-SVC", "Approved service installation with change id", approved_service, ""),
                     ("HB-TYPO", "Three password typos then success", typos, ""),
                     ("HB-SAAS", "First use of a newly adopted SaaS domain", new_saas, "C-025 may fire"),
                     ("HB-JUMP", "Administrator SSH via jump host", jump_admin, ""),
                     ("HB-MONTHEND", "Month-end finance exports (8)", month_end, ""),
                     ("HB-PIPELINE", "Pipeline creates role and attaches read-only policy", pipeline_iam, ""),
                     ("HB-POLICY", "Approved firewall policy change with change id", approved_policy, "")]
        k = 0
        for name, title, fn, note in templates:
            for i in range(5):
                t = t0 + k * 137
                k += 1
                envs = fn(t, i)
                out.append(Scenario(f"{name}-{i + 1}", "hard_benign", title, [], envs, t, params={"note": note}))
        return out

    # ---------------------------------------------------------------- feeds
    def intel_feeds(self) -> dict:
        ts = int(START - 86400)
        misp = {"Event": {"uuid": "5f1c0a2e-nexus-synthetic", "info": "Synthetic campaign NX-LAB-1", "threat_level_id": "1",
                          "timestamp": str(ts), "Tag": [{"name": "tlp:clear"}, {"name": "synthetic"}],
                          "Attribute": [{"type": "ip-dst", "value": "198.51.100.66", "to_ids": True, "timestamp": str(ts)},
                                        {"type": "domain", "value": "c2-beacon.example", "to_ids": True, "timestamp": str(ts)},
                                        {"type": "sha256", "value": "a" * 64, "to_ids": True, "timestamp": str(ts)}]}}
        stix = {"type": "bundle", "id": "bundle--nexus-synthetic", "objects": [
            {"type": "indicator", "id": "indicator--lowconf", "confidence": 30, "pattern_type": "stix",
             "pattern": "[ipv4-addr:value = '198.51.100.77']", "valid_from": iso(START - 86400), "labels": ["synthetic"]},
            {"type": "indicator", "id": "indicator--expired", "confidence": 95, "pattern_type": "stix",
             "pattern": "[ipv4-addr:value = '198.51.100.88']", "valid_from": iso(START - 90 * 86400),
             "valid_until": iso(START - 86400), "labels": ["synthetic"]},
            {"type": "indicator", "id": "indicator--dup", "confidence": 70, "pattern_type": "stix",
             "pattern": "[domain-name:value = 'c2-beacon.example']", "valid_from": iso(START - 3600), "labels": ["synthetic"]}]}
        return {"misp": misp, "stix": stix}

    def vuln_reports(self) -> dict:
        nuclei = [{"template-id": "CVE-2023-44487", "host": "srv-web-01", "ip": "10.30.0.19", "timestamp": iso(START - 3 * 86400),
                   "info": {"name": "HTTP/2 Rapid Reset (synthetic finding)", "severity": "high",
                            "classification": {"cve-id": ["cve-2023-44487"], "cvss-score": 7.5}}},
                  {"template-id": "tech-detect", "host": "srv-web-02", "ip": "10.30.0.20", "timestamp": iso(START - 3 * 86400),
                   "info": {"name": "nginx version disclosure", "severity": "info"}}]
        gb = ("<report><results>"
              "<result><host>10.20.0.11</host><nvt><name>OpenSSH synthetic weak config</name>"
              "<refs><ref type='cve' id='CVE-2023-48795'/></refs></nvt><severity>5.9</severity></result>"
              "<result><host>10.20.0.13</host><nvt><name>PostgreSQL synthetic outdated minor</name>"
              "<refs><ref type='cve' id='CVE-2024-0985'/></refs></nvt><severity>8.0</severity></result>"
              "</results></report>")
        return {"nuclei": nuclei, "greenbone_xml": gb, "scanned_at": iso(START - 2 * 86400)}


def build_dataset(seed: int, variant: str) -> dict:
    sim = Sim(seed, variant)
    benign = sim.benign()
    scenarios = sim.scenarios()
    hard = sim.hard_benign()
    # apply heartbeat suppression requested by scenarios (agent interruption)
    for sc in scenarios:
        sup = sc.params.get("suppress_heartbeats")
        if sup:
            def keep(e, sup=sup):
                r = e["raw"]
                return not (e["source"] == "nexus" and r.get("event_type") == "heartbeat"
                            and r.get("hostname") == sup["hostname"] and r["attributes"].get("sensor") == sup["sensor"]
                            and sup["from"] <= parse_time(r["event_time"]) <= sup["to"])
            benign = [e for e in benign if keep(e)]
    labels = {"variant": variant, "seed": seed, "start": iso(START), "hours": HOURS, "scenarios": {}, "hard_benign": {}}
    stream: list[tuple[float, dict]] = []
    for e in benign:
        stream.append((_ts(e), e))
    for sc in scenarios + hard:
        ids = [event_id_of(e) for e in sc.envelopes]
        entry = {"title": sc.title, "category": sc.category, "expected_rules": sc.expected_rules, "event_ids": ids,
                 "onset": iso(sc.onset), "evasive": sc.evasive, "params": sc.params, "response": sc.response}
        (labels["hard_benign"] if sc.category == "hard_benign" else labels["scenarios"])[sc.sid] = entry
        for e in sc.envelopes:
            stream.append((_ts(e), e))
    stream.sort(key=lambda x: x[0])
    envelopes = [e for _, e in stream]
    disorder = {"duplicates_injected": 0, "reordered": 0, "malformed_injected": 0}
    rng = random.Random(seed + 1)
    # delivery disorder: duplicates and local reordering (held-out and dev both get some; held-out more)
    dup_rate, swap_rate = (0.03, 0.05) if variant == "heldout" else (0.01, 0.01)
    out: list[dict] = []
    for e in envelopes:
        out.append(e)
        if rng.random() < dup_rate:
            out.append(e)
            disorder["duplicates_injected"] += 1
    for i in range(len(out) - 3):
        if rng.random() < swap_rate:
            j = i + rng.randint(1, 3)
            out[i], out[j] = out[j], out[i]
            disorder["reordered"] += 1
    malformed = [{"source": "windows_security", "raw": {"EventID": 4625}},  # missing fields
                 {"source": "cloudtrail", "raw": {"eventTime": "not-a-time", "eventName": "X"}},
                 {"source": "unknown_tool", "raw": {"x": 1}},
                 {"source": "zeek_conn", "raw": {"ts": 1, "id.orig_h": "999.1.1.1", "id.resp_h": "10.0.0.1"}},
                 {"source": "nexus", "raw": {"event_time": iso(START), "event_category": "bogus", "event_type": "x"}},
                 {"source": "nexus", "raw": {"event_time": iso(START), "event_category": "authentication",
                                             "event_type": "logon", "user_id": "x", "outcome": "maybe"}},
                 {"source": "app", "raw": {"app": "hr-portal"}},
                 {"source": "nexus", "raw": {"event_time": iso(START), "event_category": "network", "event_type": "connection",
                                             "source_ip": "10.10.0.11", "destination_ip": "10.20.0.11",
                                             "destination_port": 70000, "password": "hunter2"}}]
    for m in malformed * 3:
        pos = rng.randint(0, len(out))
        out.insert(pos, {**m, "verification_class": "SIMULATED"})
        disorder["malformed_injected"] += 1
    labels["delivery"] = disorder
    return {"envelopes": out, "labels": labels, "intel": sim.intel_feeds(), "vulns": sim.vuln_reports(),
            "inventory": sim.inv}


def _ts(e: dict) -> float:
    r = e["raw"]
    for k in ("TimeCreated", "UtcTime", "eventTime", "stageTimestamp", "time", "timestamp", "event_time"):
        if k in r:
            return parse_time(r[k])
    if "ts" in r:
        return parse_time(r["ts"])
    if "line" in r:
        return parse_time(r["line"].split(" ", 1)[0])
    return START

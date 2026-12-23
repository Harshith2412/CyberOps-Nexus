"""Source-specific parsers. Each maps one native record to a partial NCSE event dict.

Parsers raise ParseError on records they cannot interpret; the pipeline sends those to the DLQ.
Native formats follow the public shape of each tool's output (Windows Security/Sysmon XML-as-JSON,
Suricata EVE, Zeek JSON logs, Falco JSON output, Tetragon export, AWS CloudTrail records,
Kubernetes audit.k8s.io/v1 events, Cowrie JSON, Wazuh alerts.json, osquery results). Only the subset
of fields used by Nexus is mapped.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from backend.common.util import iso, parse_time


class ParseError(ValueError):
    pass


def _req(rec: dict, *keys: str) -> Any:
    cur: Any = rec
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            raise ParseError(f"missing {'.'.join(keys)}")
        cur = cur[k]
    return cur


def _t(v: Any) -> str:
    return iso(parse_time(v))


# ---------------------------------------------------------------- Windows Security log
WIN_MAP = {
    4624: ("authentication", "logon", "success"),
    4625: ("authentication", "logon", "failure"),
    4720: ("iam", "user_created", "success"),
    4728: ("iam", "group_member_added", "success"),
    4732: ("iam", "group_member_added", "success"),
    4756: ("iam", "group_member_added", "success"),
    4688: ("process", "process_start", "success"),
    7045: ("configuration", "service_created", "success"),
    4698: ("configuration", "scheduled_task_created", "success"),
    4702: ("configuration", "scheduled_task_modified", "success"),
    1102: ("configuration", "audit_log_cleared", "success"),
    4719: ("configuration", "audit_policy_changed", "success"),
}


def parse_windows_security(r: dict) -> dict:
    eid = int(_req(r, "EventID"))
    if eid not in WIN_MAP:
        raise ParseError(f"unsupported Windows EventID {eid}")
    cat, etype, outcome = WIN_MAP[eid]
    ev = {
        "event_time": _t(_req(r, "TimeCreated")), "event_category": cat, "event_type": etype,
        "outcome": outcome, "hostname": _req(r, "Computer"), "operating_system": "windows",
        "action": etype,
    }
    user = r.get("TargetUserName") or r.get("SubjectUserName")
    if user:
        ev["user_id"] = user
        ev["username"] = user
    if r.get("IpAddress") and r["IpAddress"] not in ("-", "::1"):
        ev["source_ip"] = r["IpAddress"]
    if r.get("LogonId"):
        ev["session_id"] = str(r["LogonId"])
    if eid in (4624, 4625):
        ev["authentication_method"] = {2: "interactive", 3: "network", 10: "remote_interactive"}.get(
            int(r.get("LogonType", 3)), "network")
        if r.get("SubStatus", "").lower() == "0xc0000072":
            ev["attributes"] = {"status": "account_disabled"}
    if eid in (4728, 4732, 4756):
        ev["attributes"] = {"group": r.get("GroupName", ""), "actor": r.get("SubjectUserName", ""),
                            "scope": "local" if eid == 4732 else "domain"}
        ev["user_id"] = r.get("MemberName") or user
    if eid == 4720:
        ev["attributes"] = {"actor": r.get("SubjectUserName", ""), "new_account": r.get("TargetUserName", "")}
    if eid == 4688:
        ev["process_name"] = r.get("NewProcessName", "").split("\\")[-1].lower()
        ev["parent_process"] = r.get("ParentProcessName", "").split("\\")[-1].lower()
        ev["file_path"] = r.get("NewProcessName", "")
        if r.get("NewProcessId"):
            ev["process_id"] = int(str(r["NewProcessId"]), 0)
    if eid == 7045:
        ev["attributes"] = {"service": r.get("ServiceName", ""), "image": r.get("ImagePath", "")}
    if eid in (4698, 4702):
        ev["attributes"] = {"task": r.get("TaskName", "")}
    if r.get("ChangeId"):
        ev["change_id"] = r["ChangeId"]
    return ev


# ---------------------------------------------------------------- Sysmon
def parse_sysmon(r: dict) -> dict:
    eid = int(_req(r, "EventID"))
    base = {"event_time": _t(_req(r, "UtcTime")), "hostname": _req(r, "Computer"), "operating_system": "windows"}
    if eid == 1:
        img = _req(r, "Image")
        base.update(event_category="process", event_type="process_start", action="process_start",
                    outcome="success", process_name=img.split("\\")[-1].lower(), file_path=img,
                    parent_process=r.get("ParentImage", "").split("\\")[-1].lower())
        if r.get("User"):
            base["user_id"] = r["User"].split("\\")[-1]
        if r.get("ProcessId") is not None:
            base["process_id"] = int(r["ProcessId"])
        hashes = r.get("Hashes", "")
        m = re.search(r"SHA256=([0-9A-Fa-f]{64})", hashes)
        if m:
            base["file_hash"] = m.group(1).lower()
        return base
    if eid == 3:
        base.update(event_category="network", event_type="connection", action="connect", outcome="success",
                    source_ip=_req(r, "SourceIp"), destination_ip=_req(r, "DestinationIp"),
                    destination_port=int(r.get("DestinationPort", 0)), network_protocol=r.get("Protocol", "tcp"),
                    process_name=r.get("Image", "").split("\\")[-1].lower())
        return base
    if eid == 11:
        base.update(event_category="file", event_type="file_created", action="create", outcome="success",
                    file_path=_req(r, "TargetFilename"))
        return base
    if eid == 13:
        tgt = _req(r, "TargetObject")
        etype = "startup_modified" if re.search(r"\\CurrentVersion\\Run", tgt, re.I) else "host_config_changed"
        base.update(event_category="configuration", event_type=etype, action="registry_set", outcome="success",
                    attributes={"target": tgt})
        return base
    raise ParseError(f"unsupported Sysmon EventID {eid}")


# ---------------------------------------------------------------- Linux auth (RFC3339 syslog)
_LINUX_RE = re.compile(r"^(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<prog>[\w\-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")


def parse_linux_auth(r: dict) -> dict:
    line = _req(r, "line")
    m = _LINUX_RE.match(line)
    if not m:
        raise ParseError("unparseable syslog line")
    ev: dict[str, Any] = {"event_time": _t(m["ts"]), "hostname": m["host"], "operating_system": "linux"}
    msg = m["msg"]
    if m["prog"] == "sshd":
        a = re.match(r"(Accepted|Failed) (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)", msg)
        if a:
            ev.update(event_category="authentication", event_type="logon", action="logon",
                      outcome="success" if a[1] == "Accepted" else "failure", authentication_method=a[2],
                      user_id=a[4], username=a[4], source_ip=a[5], source_port=int(a[6]))
            return ev
        d = re.match(r"User (\S+) from (\S+) not allowed because account is locked", msg)
        if d:
            ev.update(event_category="authentication", event_type="logon", action="logon", outcome="failure",
                      user_id=d[1], username=d[1], source_ip=d[2], attributes={"status": "account_disabled"})
            return ev
    if m["prog"] == "useradd":
        a = re.search(r"new user: name=(\S+?),", msg)
        if a:
            ev.update(event_category="iam", event_type="user_created", action="user_created", outcome="success",
                      attributes={"new_account": a[1], "actor": "root"})
            return ev
    if m["prog"] in ("usermod", "gpasswd"):
        a = re.search(r"add '(\S+)' to group '(\S+)'", msg)
        if a:
            ev.update(event_category="iam", event_type="group_member_added", action="group_member_added",
                      outcome="success", user_id=a[1], attributes={"group": a[2], "scope": "local", "actor": "root"})
            return ev
    if m["prog"] == "sudo":
        a = re.match(r"\s*(\S+) : .*COMMAND=(\S+)", msg)
        if a:
            ev.update(event_category="process", event_type="process_start", action="sudo", outcome="success",
                      user_id=a[1], process_name=a[2].split("/")[-1], file_path=a[2], parent_process="sudo")
            return ev
    raise ParseError(f"unsupported linux auth message from {m['prog']}")


# ---------------------------------------------------------------- Suricata EVE
def parse_suricata(r: dict) -> dict:
    et = _req(r, "event_type")
    ev = {"event_time": _t(_req(r, "timestamp")), "source_ip": _req(r, "src_ip"),
          "destination_ip": _req(r, "dest_ip"), "network_protocol": str(r.get("proto", "")).lower()}
    if r.get("src_port") is not None:
        ev["source_port"] = int(r["src_port"])
    if r.get("dest_port") is not None:
        ev["destination_port"] = int(r["dest_port"])
    if et == "alert":
        a = _req(r, "alert")
        ev.update(event_category="network", event_type="ids_alert", action=a.get("action", "allowed"),
                  outcome="success", attributes={"signature": a.get("signature", ""),
                                                 "signature_id": a.get("signature_id", 0)})
        ev["severity"] = {1: "high", 2: "medium", 3: "low"}.get(int(a.get("severity", 3)), "low")
        return ev
    if et == "flow":
        f = r.get("flow", {})
        ev.update(event_category="network", event_type="connection", action="connect", outcome="success",
                  bytes_out=int(f.get("bytes_toserver", 0)))
        return ev
    if et == "dns":
        d = _req(r, "dns")
        ev.update(event_category="dns", event_type="query", action="query", outcome="success",
                  destination_domain=str(d.get("rrname", "")).lower())
        return ev
    raise ParseError(f"unsupported EVE event_type {et}")


# ---------------------------------------------------------------- Zeek
def parse_zeek_conn(r: dict) -> dict:
    state = r.get("conn_state", "SF")
    return {"event_time": _t(_req(r, "ts")), "event_category": "network", "event_type": "connection",
            "action": "connect", "outcome": "denied" if state in ("REJ", "S0") else "success",
            "source_ip": _req(r, "id.orig_h"), "source_port": int(r.get("id.orig_p", 0)),
            "destination_ip": _req(r, "id.resp_h"), "destination_port": int(r.get("id.resp_p", 0)),
            "network_protocol": r.get("proto", "tcp"), "bytes_out": int(r.get("orig_bytes") or 0),
            "session_id": r.get("uid")}


def parse_zeek_dns(r: dict) -> dict:
    return {"event_time": _t(_req(r, "ts")), "event_category": "dns", "event_type": "query", "action": "query",
            "outcome": "success" if r.get("rcode_name", "NOERROR") == "NOERROR" else "failure",
            "source_ip": _req(r, "id.orig_h"), "destination_ip": r.get("id.resp_h") or None,
            "destination_domain": str(_req(r, "query")).lower(), "session_id": r.get("uid")}


# ---------------------------------------------------------------- Falco / Tetragon
def parse_falco(r: dict) -> dict:
    of = r.get("output_fields", {})
    pri = str(r.get("priority", "Notice")).lower()
    sev = {"emergency": "critical", "alert": "critical", "critical": "critical", "error": "high",
           "warning": "medium", "notice": "low", "informational": "low", "debug": "info"}.get(pri, "low")
    ev = {"event_time": _t(_req(r, "time")), "event_category": "container", "event_type": "runtime_alert",
          "action": "runtime_alert", "outcome": "success", "severity": sev,
          "container_id": of.get("container.id"), "container_image": of.get("container.image.repository"),
          "kubernetes_namespace": of.get("k8s.ns.name"), "workload_id": of.get("k8s.pod.name") or of.get("container.id"),
          "process_name": of.get("proc.name"), "attributes": {"rule": _req(r, "rule"), "fd": of.get("fd.name", "")}}
    if not ev["workload_id"]:
        raise ParseError("falco record without pod or container")
    return ev


def parse_tetragon(r: dict) -> dict:
    pe = _req(r, "process_exec")
    proc = _req(pe, "process")
    pod = proc.get("pod", {})
    cont = pod.get("container", {})
    return {"event_time": _t(_req(r, "time")), "event_category": "container", "event_type": "process_exec",
            "action": "exec", "outcome": "success", "process_name": proc.get("binary", "").split("/")[-1],
            "parent_process": pe.get("parent", {}).get("binary", "").split("/")[-1],
            "kubernetes_namespace": pod.get("namespace"), "workload_id": pod.get("name") or "unknown",
            "container_id": cont.get("id"), "container_image": cont.get("image", {}).get("name")}


# ---------------------------------------------------------------- AWS CloudTrail
def parse_cloudtrail(r: dict) -> dict:
    ui = r.get("userIdentity", {})
    err = r.get("errorCode")
    outcome = "success" if not err else ("denied" if "AccessDenied" in err or "Unauthorized" in err else "failure")
    principal = ui.get("userName") or (ui.get("arn", "").split("/")[-1] if ui.get("arn") else None) or ui.get("principalId")
    ev = {"event_time": _t(_req(r, "eventTime")), "event_category": "cloud", "event_type": "api_call",
          "action": _req(r, "eventName"), "cloud_action": r["eventName"], "outcome": outcome,
          "cloud_provider": "aws", "cloud_account": r.get("recipientAccountId") or ui.get("accountId", "unknown"),
          "cloud_region": r.get("awsRegion"), "source_ip": r.get("sourceIPAddress") if _is_ip(r.get("sourceIPAddress")) else None,
          "user_id": principal, "identity_type": ui.get("type", "Unknown"),
          "attributes": {"event_source": r.get("eventSource", ""), "request": r.get("requestParameters") or {},
                         "access_key_id": ui.get("accessKeyId", ""), "error": err or ""}}
    rp = r.get("requestParameters") or {}
    rid = None
    for k, fmt in (("bucketName", "s3://{}"), ("groupId", "{}"), ("roleName", "role/{}"), ("instanceId", "{}"),
                   ("name", "trail/{}"), ("trailName", "trail/{}"), ("keyId", "kms/{}"),
                   ("dbInstanceIdentifier", "rds/{}"), ("backupPlanId", "backup/{}"), ("logGroupName", "logs/{}"),
                   ("userName", "user/{}"), ("resourceId", "{}")):
        if rp.get(k):
            rid = fmt.format(rp[k])
            break
    rid = rid or (r.get("resources") or [{}])[0].get("ARN")
    if rid:
        ev["resource_id"] = rid
    if rp.get("roleArn") and str(rp["roleArn"]).count(":") >= 4:
        ev["attributes"]["target_account"] = str(rp["roleArn"]).split(":")[4]
    if r.get("tags", {}).get("change_id"):
        ev["change_id"] = r["tags"]["change_id"]
    return ev


def _is_ip(v: Any) -> bool:
    return isinstance(v, str) and bool(re.fullmatch(r"[0-9a-fA-F:.]+", v)) and any(c.isdigit() for c in v)


# ---------------------------------------------------------------- Kubernetes audit
def parse_k8s_audit(r: dict) -> dict:
    obj = r.get("objectRef", {})
    code = int(r.get("responseStatus", {}).get("code", 200))
    ro = r.get("requestObject") or {}
    spec = (ro.get("spec") or {})
    containers = spec.get("containers") or (spec.get("template", {}).get("spec", {}).get("containers") or [])
    attrs = {"resource": obj.get("resource", ""), "subresource": obj.get("subresource", ""),
             "name": obj.get("name", ""),
             "privileged": any((c.get("securityContext") or {}).get("privileged") for c in containers),
             "host_path": any("hostPath" in v for v in (spec.get("volumes") or [])),
             "images": [c.get("image", "") for c in containers]}
    ev = {"event_time": _t(_req(r, "stageTimestamp")), "event_category": "kubernetes", "event_type": "api_request",
          "action": _req(r, "verb"), "outcome": "success" if code < 400 else "denied",
          "kubernetes_namespace": obj.get("namespace") or "cluster", "user_id": r.get("user", {}).get("username"),
          "workload_id": obj.get("name") or None, "attributes": attrs}
    if attrs["images"]:
        ev["container_image"] = attrs["images"][0]
    return ev


# ---------------------------------------------------------------- Application / API gateway
def parse_app(r: dict) -> dict:
    return {"event_time": _t(_req(r, "ts")), "event_category": "application", "event_type": "api_request",
            "action": r.get("event", "request"), "application_id": _req(r, "app"), "api_route": r.get("route"),
            "http_method": r.get("method"), "http_status": int(r.get("status", 200)),
            "outcome": "success" if int(r.get("status", 200)) < 400 else "denied",
            "user_id": r.get("user"), "tenant_id": r.get("tenant"), "source_ip": r.get("client_ip"),
            "request_id": r.get("request_id"), "session_id": r.get("session"),
            "attributes": {"event": r.get("event", "request"), "user_tenant": r.get("user_tenant", r.get("tenant"))}}


# ---------------------------------------------------------------- Firewall / VPN / honeypot
def parse_firewall(r: dict) -> dict:
    return {"event_time": _t(_req(r, "ts")), "event_category": "network", "event_type": "connection",
            "action": _req(r, "action"), "outcome": "denied" if r["action"] == "deny" else "success",
            "source_ip": _req(r, "src"), "destination_ip": _req(r, "dst"), "destination_port": int(r.get("dport", 0)),
            "network_protocol": r.get("proto", "tcp"), "network_zone": r.get("src_zone"),
            "destination_zone": r.get("dst_zone"), "bytes_out": int(r.get("bytes", 0))}


def parse_vpn(r: dict) -> dict:
    return {"event_time": _t(_req(r, "ts")), "event_category": "authentication", "event_type": "vpn_connect",
            "action": "vpn_connect", "outcome": "success" if r.get("result") == "ok" else "failure",
            "user_id": _req(r, "user"), "source_ip": _req(r, "client_ip"), "authentication_method": "vpn",
            "attributes": {"geo": r.get("geo", "")}}


def parse_cowrie(r: dict) -> dict:
    return {"event_time": _t(_req(r, "timestamp")), "event_category": "honeypot", "event_type": _req(r, "eventid"),
            "action": r["eventid"].split(".")[-1], "outcome": "failure" if "failed" in r["eventid"] else "success",
            "source_ip": _req(r, "src_ip"), "username": r.get("username"), "hostname": r.get("sensor", "honeypot")}


# ---------------------------------------------------------------- Wazuh / osquery
def parse_wazuh(r: dict) -> dict:
    rule = _req(r, "rule")
    lvl = int(rule.get("level", 0))
    sev = "critical" if lvl >= 13 else "high" if lvl >= 10 else "medium" if lvl >= 7 else "low"
    agent = r.get("agent", {})
    groups = rule.get("groups", [])
    cat = "file" if "syscheck" in groups else "configuration"
    ev = {"event_time": _t(_req(r, "timestamp")), "event_category": cat,
          "event_type": "integrity_mismatch" if cat == "file" else "wazuh_alert", "action": "wazuh_alert",
          "outcome": "success", "severity": sev, "hostname": agent.get("name", "unknown"),
          "attributes": {"wazuh_rule": str(rule.get("id")), "description": rule.get("description", ""), "groups": groups}}
    if cat == "file":
        ev["file_path"] = r.get("syscheck", {}).get("path") or "unknown"
    return ev


def parse_osquery(r: dict) -> dict:
    cols = _req(r, "columns")
    ev = {"event_time": _t(_req(r, "unixTime")), "hostname": _req(r, "hostIdentifier"), "outcome": "success",
          "attributes": {"query": r.get("name"), "action": r.get("action")}}
    if r.get("name") == "processes":
        ev.update(event_category="process", event_type="process_start", action="observed",
                  process_name=str(cols.get("name", "")).lower(), file_path=cols.get("path"),
                  process_id=int(cols.get("pid", 0)))
    else:
        ev.update(event_category="configuration", event_type="host_inventory", action="observed")
    return ev


def parse_nexus(r: dict) -> dict:
    """Pre-normalised NCSE records (application/data/configuration telemetry emitted by the simulator)."""
    return dict(r)


PARSERS: dict[str, Callable[[dict], dict]] = {
    "windows_security": parse_windows_security, "sysmon": parse_sysmon, "linux_auth": parse_linux_auth,
    "suricata": parse_suricata, "zeek_conn": parse_zeek_conn, "zeek_dns": parse_zeek_dns, "falco": parse_falco,
    "tetragon": parse_tetragon, "cloudtrail": parse_cloudtrail, "k8s_audit": parse_k8s_audit,
    "app": parse_app, "firewall": parse_firewall, "vpn": parse_vpn, "cowrie": parse_cowrie,
    "wazuh": parse_wazuh, "osquery": parse_osquery, "nexus": parse_nexus,
}

"""Builders for native-format raw records (as each tool would emit them). Every record is wrapped in an
ingestion envelope {"source", "raw", "verification_class": "SIMULATED"} and is later parsed by the same
ingestion pipeline used for live sources."""
from __future__ import annotations

from backend.common.util import canonical_json, iso, stable_id


def env(source: str, raw: dict) -> dict:
    return {"source": source, "raw": raw, "verification_class": "SIMULATED"}


def event_id_of(envelope: dict) -> str:
    """Same fingerprint the ingestion pipeline assigns (used only for ground-truth labelling)."""
    from backend.ingestion.pipeline import redact
    return stable_id("ev", envelope["source"], canonical_json(redact(envelope["raw"])))


class Raw:
    def __init__(self) -> None:
        self.rec = 100000

    def _n(self) -> int:
        self.rec += 1
        return self.rec

    def win(self, eid: int, t: float, computer: str, **f) -> dict:
        return env("windows_security", {"EventID": eid, "TimeCreated": iso(t), "Computer": computer,
                                        "EventRecordID": self._n(), **f})

    def logon(self, t, computer, user, ip, ok=True, logon_type=3, disabled=False) -> dict:
        f = {"TargetUserName": user, "IpAddress": ip, "LogonType": logon_type, "LogonId": hex(self._n())}
        if disabled:
            f["SubStatus"] = "0xC0000072"
        return self.win(4624 if ok else 4625, t, computer, **f)

    def sysmon_proc(self, t, host, user, image, parent, pid=None, sha=None) -> dict:
        r = {"EventID": 1, "UtcTime": iso(t), "Computer": host, "Image": image, "ParentImage": parent,
             "User": f"NWM\\{user}" if user else "", "ProcessId": pid or (self._n() % 60000 + 1000),
             "RecordID": self._n()}
        if sha:
            r["Hashes"] = f"SHA256={sha}"
        return env("sysmon", r)

    def sysmon_reg(self, t, host, target) -> dict:
        return env("sysmon", {"EventID": 13, "UtcTime": iso(t), "Computer": host, "TargetObject": target,
                              "RecordID": self._n()})

    def linux(self, t, host, prog, msg) -> dict:
        return env("linux_auth", {"line": f"{iso(t)} {host} {prog}[{self._n() % 30000 + 100}]: {msg}"})

    def zconn(self, t, src, dst, dport, state="SF", proto="tcp", nbytes=1200) -> dict:
        n = self._n()
        return env("zeek_conn", {"ts": round(t, 6), "uid": f"C{n:x}", "id.orig_h": src, "id.orig_p": 40000 + n % 20000,
                                 "id.resp_h": dst, "id.resp_p": dport, "proto": proto, "conn_state": state,
                                 "orig_bytes": nbytes})

    def zdns(self, t, src, query, rcode="NOERROR") -> dict:
        return env("zeek_dns", {"ts": round(t, 6), "uid": f"D{self._n():x}", "id.orig_h": src, "id.resp_h": "10.20.0.101",
                                "query": query, "qtype_name": "A", "rcode_name": rcode})

    def fw(self, t, action, src, dst, dport, src_zone=None, dst_zone=None) -> dict:
        r = {"ts": iso(t), "action": action, "src": src, "dst": dst, "dport": dport, "proto": "tcp", "rule": self._n()}
        if src_zone:
            r["src_zone"] = src_zone
        if dst_zone:
            r["dst_zone"] = dst_zone
        return env("firewall", r)

    def ct(self, t, name, user, region="us-east-1", ip="10.60.0.2", params=None, error=None, key=None,
           account="111122223333", source="iam.amazonaws.com", utype="IAMUser") -> dict:
        ui = {"type": utype, "userName": user, "accountId": account, "arn": f"arn:aws:iam::{account}:user/{user}"}
        if key:
            ui["accessKeyId"] = key
        r = {"eventVersion": "1.08", "eventTime": iso(t), "eventName": name, "eventSource": source, "awsRegion": region,
             "sourceIPAddress": ip, "userIdentity": ui, "recipientAccountId": account,
             "requestParameters": params or {}, "eventID": stable_id("ct", self._n())}
        if error:
            r["errorCode"] = error
        return env("cloudtrail", r)

    def k8s(self, t, verb, resource, ns, name, user, code=200, images=None, privileged=False, host_path=False,
            subresource=None) -> dict:
        obj = {"resource": resource, "namespace": ns, "name": name}
        if subresource:
            obj["subresource"] = subresource
        ro = None
        if images:
            ro = {"spec": {"containers": [{"name": "c", "image": i, "securityContext": {"privileged": privileged}}
                                          for i in images],
                           "volumes": [{"name": "h", "hostPath": {"path": "/"}}] if host_path else []}}
        r = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": stable_id("k8s", self._n()), "stage": "ResponseComplete",
             "verb": verb, "objectRef": obj, "user": {"username": user}, "responseStatus": {"code": code},
             "stageTimestamp": iso(t)}
        if ro:
            r["requestObject"] = ro
        return env("k8s_audit", r)

    def app(self, t, app, route, user, ip, status=200, method="GET", event="request", tenant="t-001",
            user_tenant="t-001") -> dict:
        return env("app", {"ts": iso(t), "app": app, "route": route, "method": method, "status": status, "user": user,
                           "client_ip": ip, "event": event, "tenant": tenant, "user_tenant": user_tenant,
                           "request_id": f"req-{self._n():x}"})

    def vpn(self, t, user, ip, geo="US", ok=True) -> dict:
        return env("vpn", {"ts": iso(t), "user": user, "client_ip": ip, "geo": geo, "result": "ok" if ok else "fail",
                           "seq": self._n()})

    def falco(self, t, rule, ns, pod, proc, image, priority="Warning") -> dict:
        return env("falco", {"time": iso(t), "rule": rule, "priority": priority,
                             "output_fields": {"container.id": f"c{self._n():x}", "container.image.repository": image,
                                               "k8s.ns.name": ns, "k8s.pod.name": pod, "proc.name": proc}})

    def tetragon(self, t, ns, pod, binary, parent, image) -> dict:
        return env("tetragon", {"time": iso(t), "process_exec": {
            "process": {"binary": binary, "exec_id": stable_id("tg", self._n()),
                        "pod": {"namespace": ns, "name": pod, "container": {"id": f"c{self._n():x}", "image": {"name": image}}}},
            "parent": {"binary": parent}}})

    def cowrie(self, t, src, username, eventid="cowrie.login.failed") -> dict:
        return env("cowrie", {"timestamp": iso(t), "eventid": eventid, "src_ip": src, "username": username,
                              "session": f"s{self._n():x}", "sensor": "hp-ssh-01"})

    def wazuh_fim(self, t, agent, path) -> dict:
        return env("wazuh", {"timestamp": iso(t), "rule": {"id": 550, "level": 7, "description": "Integrity checksum changed.",
                                                           "groups": ["ossec", "syscheck"]},
                             "agent": {"name": agent, "id": f"{self._n() % 999:03d}"}, "syscheck": {"path": path},
                             "id": str(self._n())})

    def nexus(self, t, category, etype, **f) -> dict:
        r = {"event_time": iso(t), "event_category": category, "event_type": etype, "action": f.pop("action", etype)}
        r.update(f)
        r.setdefault("attributes", {})
        r["attributes"]["seq"] = self._n()
        return env("nexus", r)

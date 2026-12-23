"""Security context shared by detection, risk and response: assets, identities, reference lists, baselines,
threat intel and vulnerabilities. Also provides ingestion-time enrichment."""
from __future__ import annotations

import ipaddress
from typing import Any

from backend.intelligence.service import IntelService
from backend.vulnerabilities.service import VulnService


class Context:
    def __init__(self, inventory: dict):
        self.inventory = inventory
        self.assets: dict[str, dict] = {a["asset_id"]: a for a in inventory["assets"]}
        if len(self.assets) != len(inventory["assets"]):
            raise ValueError("asset_id collision in inventory")
        self.by_host = {a["hostname"].lower(): a for a in inventory["assets"]}
        self.by_ip = {a["ip_address"]: a for a in inventory["assets"] if a.get("ip_address")}
        self.identities: dict[str, dict] = {i["user_id"]: i for i in inventory["identities"]}
        self.refs: dict[str, Any] = {}
        for k, v in inventory["refs"].items():
            if isinstance(v, list) and v and isinstance(v[0], list):
                self.refs[k] = {tuple(x) for x in v}
            elif isinstance(v, list):
                self.refs[k] = set(v)
            else:
                self.refs[k] = v
        self.baselines = inventory["baselines"]
        self.zones = inventory["zones"]
        self.ti = IntelService()
        self.vulns = VulnService(self.resolve_asset_id)

    # ------------------------------------------------------------------
    def resolve_asset_id(self, host_or_ip: str | None) -> str | None:
        a = self.asset_for(host_or_ip)
        return a["asset_id"] if a else None

    def asset_for(self, key: str | None) -> dict | None:
        if not key:
            return None
        if key in self.assets:
            return self.assets[key]
        return self.by_host.get(str(key).lower()) or self.by_ip.get(str(key))

    def zone_for_ip(self, ip: str | None) -> str | None:
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        rfc1918 = any(addr in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
        if not rfc1918:  # documentation ranges (RFC 5737) used in the lab are treated as internet
            return "internet"
        for zone, prefix in self.zones.items():
            if ip.startswith(prefix + "."):
                return zone
        return "unknown"

    def identity_privileged(self, user_id: str | None) -> bool:
        i = self.identities.get(user_id or "")
        return bool(i and i.get("privileged"))

    # ------------------------------------------------------------------
    def enrich(self, ev: dict) -> dict:
        """Attach asset and identity context at ingestion. Never overrides values provided by the source."""
        asset = self.asset_for(ev.get("asset_id")) or self.asset_for(ev.get("hostname")) \
            or self.asset_for(ev.get("resource_id")) or self.asset_for(ev.get("workload_id")) \
            or self.asset_for(ev.get("application_id"))
        if not asset and ev.get("event_category") in ("network", "dns", "authentication"):
            asset = self.asset_for(ev.get("source_ip")) if ev.get("event_category") != "authentication" \
                else self.asset_for(ev.get("destination_ip"))
        if asset:
            ev.setdefault("asset_id", asset["asset_id"])
            ev.setdefault("hostname", asset["hostname"])
            ev.setdefault("asset_criticality", asset["criticality"])
            ev.setdefault("department", asset["department"])
            ev.setdefault("environment", asset["environment"])
        if ev.get("source_ip") and not ev.get("network_zone"):
            z = self.zone_for_ip(ev["source_ip"])
            if z:
                ev["network_zone"] = z
        if ev.get("destination_ip") and not ev.get("destination_zone"):
            z = self.zone_for_ip(ev["destination_ip"])
            if z:
                ev["destination_zone"] = z
        ident = self.identities.get(ev.get("user_id") or "")
        if ident:
            ev.setdefault("identity_type", ident["identity_type"])
            ev.setdefault("department", ident["department"])
        return ev

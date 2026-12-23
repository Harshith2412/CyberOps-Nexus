"""CyberOps Nexus platform: wires ingestion, detection, correlation, risk, intel, incidents, response, evidence,
hunting and reporting into one process (Simulation / Local Core profile)."""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from backend.common.util import ROOT, iso, parse_time
from backend.context import Context
from backend.correlation.engine import CorrelationEngine
from backend.detection.engine import DetectionEngine, load_rules
from backend.evidence.service import EvidenceService
from backend.hunting.engine import load_hunts
from backend.incidents.service import IncidentService
from backend.ingestion.pipeline import IngestionPipeline
from backend.response.engine import ResponseEngine, SimulatedEnvironment
from backend.risk.engine import RiskEngine
from backend.storage.db import Database, dumps


class SimClock:
    """Clock that follows event time during simulation runs (simulated-clock measurements)."""

    def __init__(self, start: float):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance_to(self, t: float) -> None:
        self.now = max(self.now, t)

    def tick(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class Platform:
    def __init__(self, inventory: dict, data_dir: Path, clock: Callable[[], float] | None = None,
                 db_path: Path | str | None = None, profile: str = "simulation"):
        self.profile = profile
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.clock = clock or time.time
        self.ctx = Context(inventory)
        self.db = Database(db_path or self.data_dir / "nexus.db")
        self.rules = load_rules(ROOT / "detections" / "rules")
        self.engine = DetectionEngine(self.rules, self.ctx)
        self.correlation = CorrelationEngine(self.ctx)
        self.risk = RiskEngine(self.ctx)
        self.hunts = load_hunts(ROOT / "hunting" / "queries")
        self.events: list[dict] = []
        self.events_by_id: dict[str, dict] = {}
        self.pending: list[dict] = []
        self.pipeline = IngestionPipeline(enricher=self.ctx.enrich, dlq_path=self.data_dir / "dead_letter.jsonl",
                                          clock=self.clock)
        self.incidents = IncidentService(self.db, clock=self.clock, emit_event=self.pending.append)
        self.evidence = EvidenceService(self.db, self.data_dir / "evidence_store", clock=self.clock,
                                        emit_event=self.pending.append)
        self.env = SimulatedEnvironment(inventory)
        self.response = ResponseEngine(self.db, self.env, self.ctx, clock=self.clock, emit_event=self.pending.append,
                                       audit=self.audit)
        self.groups: dict[str, dict] = {}
        self.group_risk: dict[str, dict] = {}
        self.enrichment: dict[str, dict] = {}
        self.metrics: dict[str, float] = {"checkpoints": 0}
        self.alert_detect_wall: dict[str, float] = {}
        self.notifications: list[dict] = []
        self.workflow_runs: list[dict] = []

    # ------------------------------------------------------------------ audit
    def audit(self, actor: str, action: str, resource: str, outcome: str, roles: set[str] | None = None,
              correlation_id: str | None = None, detail: Any = None) -> None:
        self.db.execute("INSERT INTO audit_log(at, actor, roles, action, resource, outcome, correlation_id, detail)"
                        " VALUES (?,?,?,?,?,?,?,?)", (iso(self.clock()), actor, ",".join(sorted(roles or [])), action,
                                                      resource, outcome, correlation_id, dumps(detail or {})))

    # ------------------------------------------------------------------ feeds
    def load_intel(self, feeds: dict) -> dict:
        n1 = self.ctx.ti.import_misp_event(feeds["misp"])
        n2 = self.ctx.ti.import_stix_bundle(feeds["stix"])
        return {"misp_attributes": n1, "stix_indicators": n2, "indicators": len(self.ctx.ti.indicators)}

    def load_vulns(self, reports: dict) -> dict:
        n1 = self.ctx.vulns.import_nuclei_jsonl(reports["nuclei"])
        n2 = self.ctx.vulns.import_greenbone_xml(reports["greenbone_xml"], reports["scanned_at"])
        return {"nuclei": n1, "greenbone": n2, "findings": len(self.ctx.vulns.findings),
                "unmatched": len(self.ctx.vulns.unmatched)}

    # ------------------------------------------------------------------ streaming
    def _store(self, ev: dict) -> None:
        self.events.append(ev)
        self.events_by_id[ev["event_id"]] = ev

    def _process(self, ev: dict) -> list[dict]:
        alerts = self.engine.process(ev)
        wall = time.perf_counter()
        for a in alerts:
            self.alert_detect_wall[a["alert_id"]] = wall
            if a["category"] != "J":  # persist the detection event the engine re-injected (for hunts/forensics)
                det = self.engine._detection_event(a)
                if det["event_id"] not in self.events_by_id:
                    self._store(det)
        return alerts

    def drain_pending(self) -> list[dict]:
        out = []
        while self.pending:
            ev = self.pending.pop(0)
            self._store(ev)
            out.extend(self._process(ev))
        return out

    def run_stream(self, envelopes: list[dict], checkpoint_every: float = 300.0) -> dict:
        t0 = time.perf_counter()
        next_cp = None
        new_alerts = 0
        for env in envelopes:
            ev = self.pipeline.ingest_one(env)
            if ev is None:
                continue
            if isinstance(self.clock, SimClock):
                self.clock.advance_to(ev["_ts"])
            self._store(ev)
            new_alerts += len(self._process(ev))
            new_alerts += len(self.drain_pending())
            wm = self.engine.watermark
            if next_cp is None:
                next_cp = wm + checkpoint_every
            if wm >= next_cp:  # periodic checkpoint: missing-telemetry evaluation
                new_alerts += len(self.checkpoint(wm))
                next_cp = wm + checkpoint_every
        new_alerts += len(self.checkpoint(self.engine.watermark + 60))
        elapsed = time.perf_counter() - t0
        self.metrics.update({"stream_wall_seconds": elapsed, "events_accepted": self.pipeline.stats.accepted})
        return {"accepted": self.pipeline.stats.accepted, "alerts_new": new_alerts, "wall_seconds": elapsed}

    def checkpoint(self, now: float) -> list[dict]:
        self.metrics["checkpoints"] += 1
        out = self.engine.flush(now)
        for ev in self.ctx.vulns.expired_exception_events(now):
            if ev["event_id"] not in self.events_by_id:
                self.pending.append(ev)
        for a in out:
            self.alert_detect_wall[a["alert_id"]] = time.perf_counter()
            if a["category"] != "J":  # re-inject absence alerts for correlation rules
                det = self.engine._detection_event(a)
                if det["event_id"] not in self.events_by_id:
                    self._store(det)
                out.extend(x for x in self.engine.process(det))
        out.extend(self.drain_pending())
        return out

    # ------------------------------------------------------------------ correlation + incidents
    def correlate(self) -> list[dict]:
        alerts = list(self.engine.alerts.values())
        groups = self.correlation.group(alerts)
        self.groups = {g["group_id"]: g for g in groups}
        now = self.clock()
        for g in groups:
            galerts = [self.engine.alerts[a] for a in g["alert_ids"]]
            self.group_risk[g["group_id"]] = self.risk.score(g["group_id"], galerts, now)
        return groups

    def enrich_alert(self, alert: dict) -> dict:
        """SOAR-01..04: asset, identity, intel and vulnerability enrichment with recorded sources."""
        now = self.clock()
        ents = alert["entities"]
        assets = [self.ctx.asset_for(a) for a in ents.get("asset_id", [])]
        idents = [self.ctx.identities.get(u) for u in ents.get("user_id", [])]
        ti = self.ctx.ti.enrich_values({f: v for f in ("source_ip", "destination_ip") for v in ents.get(f, [])[:3]}, now)
        for f in ("source_ip", "destination_ip"):
            for v in ents.get(f, [])[:5]:
                for h in self.ctx.ti.enrich_values({f: v}, now):
                    if h not in ti:
                        ti.append(h)
        vulns = [f.to_dict() for a in assets if a for f in self.ctx.vulns.open_for_asset(a["asset_id"])]
        rec = {"alert_id": alert["alert_id"], "enriched_at": iso(now),
               "assets": [{k: a[k] for k in ("asset_id", "hostname", "criticality", "exposure", "department",
                                             "monitoring_status")} for a in assets if a],
               "identities": [{k: i.get(k) for k in ("user_id", "department", "identity_type", "privileged", "status")}
                              for i in idents if i],
               "intel": ti, "vulnerabilities": [{k: v[k] for k in ("finding_id", "cve", "cvss", "severity", "status")}
                                                for v in vulns],
               "sources": ["inventory", "identity_store", "intel_service", "vulnerability_service"]}
        rec["risk"] = self.risk.score(alert["alert_id"], [alert], now)
        self.enrichment[alert["alert_id"]] = rec
        return rec

    def create_incidents(self) -> list[dict]:
        """SOAR-05 automatic incident creation for incident-candidate groups (idempotent)."""
        created = []
        for gid, g in self.groups.items():
            if not g["incident_candidate"]:
                continue
            for aid in g["alert_ids"]:
                if aid not in self.enrichment:
                    self.enrich_alert(self.engine.alerts[aid])
            inc = self.incidents.create_from_group(g, self.group_risk.get(gid))
            created.append(inc)
        return created

    def notify(self, recipient: str, subject: str, body: str, channel: str = "in_app") -> dict:
        n = {"at": iso(self.clock()), "recipient": recipient, "channel": channel, "subject": subject, "body": body}
        self.db.execute("INSERT INTO notifications(at, recipient, channel, subject, body) VALUES (?,?,?,?,?)",
                        (n["at"], recipient, channel, subject, body))
        self.notifications.append(n)
        return n

    # ------------------------------------------------------------------ helpers
    def find_incident_for_events(self, event_ids: list[str]) -> dict | None:
        ids = set(event_ids)
        for inc in self.incidents.list(limit=10000):
            g = self.groups.get(inc["group_id"])
            if g and ids & set(g["source_event_ids"]):
                return inc
        return None

    def save_events(self, path: Path) -> int:
        n = 0
        with open(path, "w") as fh:
            for ev in self.events:
                fh.write(json.dumps({k: v for k, v in ev.items() if not k.startswith("_")}, default=str) + "\n")
                n += 1
        return n


def ts(v: str) -> float:
    return parse_time(v)

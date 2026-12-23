"""Forensic tool-output ingestion (contract level), unified timelines and safe sample analysis.

Live tool execution status in this build:
  Volatility 3, Sleuth Kit/Autopsy, Plaso/Timesketch, Velociraptor, Hayabusa, CAPE, Ghidra -> BLOCKED/NOT_RUN
  (not installed; no authorized memory/disk images). Parsers below are CONTRACT_TESTED against fixture files
  that follow each tool's documented output format. YARA (yara-python) is LIVE_LOCAL.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from backend.common.util import iso, parse_time, sha256_bytes


class ForensicParseError(ValueError):
    pass


# ---------------------------------------------------------------- Volatility 3 (JSON renderer: -r json)
def parse_vol3_pslist(doc: list[dict]) -> list[dict]:
    """windows.pslist / windows.pstree JSON renderer output -> process records."""
    out = []
    for row in doc:
        if "PID" not in row or "ImageFileName" not in row:
            raise ForensicParseError("not a vol3 pslist row")
        out.append({"pid": int(row["PID"]), "ppid": int(row.get("PPID", 0)), "name": str(row["ImageFileName"]).lower(),
                    "create_time": row.get("CreateTime"), "threads": row.get("Threads"),
                    "wow64": row.get("Wow64", False)})
        for child in row.get("__children", []):
            out.extend(parse_vol3_pslist([child]))
    return out


def process_tree_anomalies(procs: list[dict], suspicious_pairs: set[tuple]) -> list[dict]:
    by_pid = {p["pid"]: p for p in procs}
    findings = []
    for p in procs:
        parent = by_pid.get(p["ppid"])
        if parent and (parent["name"], p["name"]) in suspicious_pairs:
            findings.append({"type": "suspicious_parent_child", "parent": parent["name"], "child": p["name"],
                             "pid": p["pid"], "observed": True})
        if not parent and p["ppid"] not in (0, 4):
            findings.append({"type": "orphan_process", "name": p["name"], "pid": p["pid"], "ppid": p["ppid"],
                             "observed": True})
    return findings


# ---------------------------------------------------------------- Sleuth Kit (fls -m bodyfile format)
def parse_bodyfile(text: str) -> list[dict]:
    """MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime"""
    out = []
    for line in text.strip().splitlines():
        parts = line.split("|")
        if len(parts) != 11:
            raise ForensicParseError("bodyfile lines must have 11 fields")
        name = parts[1]
        out.append({"path": name.replace(" (deleted)", ""), "deleted": "(deleted)" in name, "inode": parts[2],
                    "mode": parts[3], "size": int(parts[6]), "atime": iso(int(parts[7])), "mtime": iso(int(parts[8])),
                    "ctime": iso(int(parts[9])), "crtime": iso(int(parts[10])) if parts[10] != "0" else None})
    return out


# ---------------------------------------------------------------- Plaso (psort -o json_line)
def parse_plaso_jsonl(text: str) -> list[dict]:
    out = []
    for line in text.strip().splitlines():
        r = json.loads(line)
        if "timestamp" not in r or "message" not in r:
            raise ForensicParseError("plaso json_line requires timestamp and message")
        out.append({"time": iso(int(r["timestamp"]) / 1_000_000), "source": r.get("parser", "plaso"),
                    "description": r["message"], "timestamp_desc": r.get("timestamp_desc", "")})
    return out


# ---------------------------------------------------------------- unified timeline
def build_timeline(events: list[dict], alerts: list[dict], jobs: list[dict], evidence: list[dict],
                   extra: list[dict] | None = None) -> list[dict]:
    """Merge source events, detections, response actions and evidence collection.
    Keeps event_time (when it happened) distinct from ingestion/collection time."""
    rows: list[dict] = []
    for e in events:
        rows.append({"time": e["event_time"], "kind": "event", "source": e.get("event_source"),
                     "summary": _summ(e), "ingestion_time": e.get("ingestion_time"), "ref": e["event_id"],
                     "verification_class": e.get("verification_class")})
    for a in alerts:
        rows.append({"time": a["first_time"], "kind": "detection", "source": "nexus_detection",
                     "summary": f"{a['rule_id']} {a['rule_name']} ({a['severity']})", "detected_at": a["last_time"],
                     "ref": a["alert_id"], "verification_class": a["verification_class"]})
    for j in jobs:
        rows.append({"time": j["requested_at"], "kind": "response", "source": "nexus_response",
                     "summary": f"{j['operation']} on {j['target']} -> {j['state']}", "ref": j["job_id"],
                     "verification_class": j.get("verification_class")})
    for v in evidence:
        rows.append({"time": v["collection_timestamp"], "kind": "evidence", "source": "nexus_evidence",
                     "summary": f"{v['evidence_type']} sha256={v['sha256'][:16]}...", "ref": v["evidence_id"],
                     "verification_class": v["verification_class"]})
    rows.extend(extra or [])
    rows.sort(key=lambda r: parse_time(r["time"]))
    return rows


def _summ(e: dict) -> str:
    parts = [e.get("event_category", ""), e.get("event_type", "")]
    for f in ("user_id", "hostname", "source_ip", "destination_ip", "process_name", "cloud_action", "file_path",
              "api_route", "workload_id", "outcome"):
        if e.get(f) not in (None, ""):
            parts.append(f"{f}={e[f]}")
    return " ".join(str(p) for p in parts if p)


# ---------------------------------------------------------------- safe sample analysis
MAGIC = {b"MZ": "pe_executable", b"\x7fELF": "elf_executable", b"%PDF": "pdf_document", b"PK\x03\x04": "zip_archive",
         b"#!": "script"}


def file_metadata(name: str, data: bytes) -> dict:
    kind = "unknown"
    for sig, k in MAGIC.items():
        if data.startswith(sig):
            kind = k
            break
    if kind == "unknown" and all(32 <= b < 127 or b in (9, 10, 13) for b in data[:512]):
        kind = "text"
    import hashlib
    return {"name": re.sub(r"[^A-Za-z0-9._-]", "_", name)[:120], "size": len(data), "sha256": sha256_bytes(data),
            "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(), "type": kind,  # md5 for intel matching only
            "printable_strings": sorted(set(re.findall(rb"[ -~]{6,}", data)))[:20] and
            [s.decode() for s in sorted(set(re.findall(rb"[ -~]{6,}", data)))[:20]]}


def yara_scan(rules_path: Path, data: bytes) -> list[dict]:
    import yara  # LIVE_LOCAL: yara-python
    rules = yara.compile(filepath=str(rules_path))
    return [{"rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta)} for m in rules.match(data=data, timeout=10)]


def parse_cape_report(doc: dict) -> dict:
    """Subset of a CAPE report.json: target, signatures, network IOCs. Report-format fixture only."""
    tgt = doc.get("target", {}).get("file", {})
    if not tgt.get("sha256"):
        raise ForensicParseError("CAPE report missing target.file.sha256")
    net = doc.get("network", {})
    iocs = [{"type": "ip", "value": h} for h in net.get("hosts", [])] + \
           [{"type": "domain", "value": d.get("domain")} for d in net.get("domains", []) if d.get("domain")]
    return {"sha256": tgt["sha256"], "name": tgt.get("name"), "score": doc.get("malscore", 0),
            "signatures": [s.get("name") for s in doc.get("signatures", [])], "iocs": iocs,
            "analysis_environment": doc.get("info", {}).get("machine", {}).get("name", "unknown")}


class SampleRegistry:
    """Registers safe samples; dynamic detonation is disabled by design."""
    DYNAMIC_ANALYSIS_ENABLED = False

    def __init__(self, yara_rules: Path):
        self.yara_rules = yara_rules
        self.samples: dict[str, dict] = {}

    def register(self, name: str, data: bytes, submitted_by: str, declared_benign: bool) -> dict:
        if not declared_benign:
            raise PermissionError("only declared-benign training samples may be registered in this lab")
        meta = file_metadata(name, data)
        meta["yara"] = yara_scan(self.yara_rules, data)
        meta["classification"] = "flagged" if meta["yara"] else "no_match"
        meta["submitted_by"] = submitted_by
        meta["dynamic_analysis"] = "disabled (no isolated sandbox; never executed on host)"
        self.samples[meta["sha256"]] = meta
        return meta

    def detonate(self, sha256: str) -> None:
        raise PermissionError("dynamic analysis is disabled by default and requires an isolated CAPE deployment")

    def ingest_sandbox_report(self, doc: dict, intel: Any, now: float) -> dict:
        rep = parse_cape_report(doc)
        added = 0
        for ioc in rep["iocs"]:
            intel.upsert(ioc["type"], ioc["value"], 40, f"sandbox-report:{rep['sha256'][:12]}", now,
                         expires=now + 14 * 86400, tags=["sandbox", "analyst-review-required"])
            added += 1
        rep["indicators_added"] = added
        rep["note"] = "Sandbox-derived indicators are low confidence (40) until analyst review."
        return rep

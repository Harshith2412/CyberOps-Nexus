"""CyberOps Nexus command-line interface (used by the Makefile). Exit codes: 0 ok, 1 failure, 2 BLOCKED by environment."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BLOCKED = 2


def _boot():
    from backend.api.app import bootstrap_platform
    return bootstrap_platform(Path(tempfile.mkdtemp(prefix="nexus-cli-")))


def cmd_doctor(a) -> int:
    checks = {"python>=3.11": sys.version_info >= (3, 11)}
    for mod in ("fastapi", "yaml", "pytest", "yara", "sigma", "matplotlib", "defusedxml"):
        try:
            __import__(mod)
            checks[f"py:{mod}"] = True
        except ImportError:
            checks[f"py:{mod}"] = False
    tools = {t: bool(shutil.which(t)) for t in ("podman", "docker", "go", "rustc", "pwsh", "node")}
    print(json.dumps({"platform": platform.platform(), "cpu": os.cpu_count(), "python": sys.version.split()[0],
                      "required": checks, "optional_tools": tools,
                      "profiles": {"simulation": all(checks.values()),
                                   "local_core/local_soc": "BLOCKED" if not (tools["podman"] or tools["docker"]) else "available"}},
                     indent=2))
    return 0 if all(checks.values()) else 1


def cmd_seed(a) -> int:
    from backend.common.util import write_json, write_jsonl
    from lab.simulator.generate import build_dataset
    for v, seed in (("dev", 1337), ("heldout", 9001)):
        ds = build_dataset(seed, v)
        d = ROOT / "evaluation" / "datasets" / v
        write_jsonl(d / "envelopes.jsonl", ds["envelopes"])
        write_json(d / "labels.json", ds["labels"])
        print(f"{v}: {len(ds['envelopes'])} envelopes, {len(ds['labels']['scenarios'])} scenarios, "
              f"{len(ds['labels']['hard_benign'])} hard-benign sequences")
    write_json(ROOT / "lab" / "assets" / "inventory.json", ds["inventory"])
    return 0


def cmd_pipeline(a) -> int:
    p = _boot()
    s = p.pipeline.stats
    out = {"ingest": {"accepted": s.accepted, "duplicates": s.duplicates, "dead_lettered": s.dead_lettered, "by_reason": s.by_reason},
           "detect": {"alerts": len(p.engine.alerts), "duplicate_merges": p.engine.stats.duplicate_merges},
           "correlate": {"groups": len(p.groups), "incident_candidates": sum(g["incident_candidate"] for g in p.groups.values()),
                         "incidents": len(p.incidents.list(limit=10000))}}
    print(json.dumps(out if a.stage == "all" else out[a.stage], indent=2))
    return 0


def cmd_hunt(a) -> int:
    from backend.hunting.engine import run_hunt
    p = _boot()
    for h in p.hunts:
        r = run_hunt(h, p.events, p.ctx)
        print(f"{h['id']:12} {r['matched_events']:6} events {r['result_rows']:4} rows  {h['name']}")
    return 0


def _demo_step(n, title, detail=""):
    print(f"\n[{n:02d}] {title}")
    if detail:
        print("     " + str(detail).replace("\n", "\n     "))


def cmd_demo(a) -> int:
    """Mandatory end-to-end demonstration (Section 37) on the simulation profile."""
    from backend.reporting.reports import incident_report_markdown
    from evaluation.run_evaluation import exercise, sync_env
    p = _boot()
    lab = p.labels["scenarios"]["SCN-38"]
    user = lab["params"]["user"]
    ids = set(lab["event_ids"])
    _demo_step(1, "Enterprise asset inventory (modeled)", f"{len(p.ctx.assets)} assets, {len(p.ctx.identities)} identities")
    _demo_step(2, "Initial benign telemetry", f"{p.pipeline.stats.accepted} events accepted; {p.pipeline.stats.dead_lettered} malformed dead-lettered")
    evs = [p.events_by_id[e] for e in lab["event_ids"] if e in p.events_by_id]
    for n, kind in ((3, "authentication"), (4, "iam"), (5, "application")):
        sel = [e for e in evs if e["event_category"] == kind]
        _demo_step(n, {"authentication": "Controlled authentication anomaly", "iam": "Unexpected privilege modification",
                       "application": "Related application observation"}[kind],
                   "\n".join(f"{e['event_time']} {e['event_type']} {e.get('outcome', '')} user={e.get('user_id')} src={e.get('source_ip', '')}"
                             f" {e.get('api_route', '')}" for e in sel))
    alerts = [x for x in p.engine.alerts.values() if ids & set(x["source_event_ids"])]
    _demo_step(6, "Detection rule execution", "\n".join(f"{x['rule_id']} {x['rule_name']} [{x['severity']}]" for x in alerts
                                                       if x["category"] != "J"))
    _demo_step(7, "Multi-source correlation", "\n".join(f"{x['rule_id']} {x['rule_name']}" for x in alerts if x["category"] == "J"))
    inc = p.find_incident_for_events(lab["event_ids"])
    enr = p.enrich_alert(alerts[0])
    _demo_step(8, "Threat-intelligence enrichment", f"intel hits: {enr['intel'] or 'none (source not in any feed)'}")
    _demo_step(9, "Risk reassessment", f"group risk {inc['risk']['score']} ({inc['risk']['band']}), missing inputs {inc['risk']['missing_inputs']}")
    _demo_step(10, "Automatic incident creation", f"{inc['incident_id']} severity={inc['severity']} confidence={inc['confidence']}")
    sync_env(p)
    res = exercise(p, "SCN-38", lab)
    inc = p.incidents.get(inc["incident_id"])
    _demo_step(11, "Analyst investigation", f"steps: {', '.join(res['steps'][:3])}; owner={inc['owner']}")
    _demo_step(12, "Forensic evidence collection", "\n".join(f"{e['evidence_id']} sha256={e['sha256']}" for e in p.evidence.list(inc['incident_id'])))
    _demo_step(13, "Response dry run", json.dumps({k: res["dry_run"][k] for k in ("intended_change", "current_state", "impact", "reversible")}))
    _demo_step(14, "Authorized approval", f"requester inv.alex, approver appr.sam (independent), job {res['job']['job_id']}")
    _demo_step(15, "Containment execution", f"state={res['job']['state']} attempts={res['job']['attempts']} wall={res['execute_wall_ms']} ms")
    _demo_step(16, "Independent verification", json.dumps(res["job"]["verification"]))
    _demo_step(17, "Recovery", f"recovery validation passed={res['recovery_validation']}; incident state={res['incident_state']}")
    _demo_step(18, "Post-incident recommendations", "\n".join(f"[{r['area']}] {r['recommendation']}" for r in inc["recommendations"]))
    rep = ROOT / "reports" / "demo_incident_report.md"
    rep.write_text(incident_report_markdown(p, inc["incident_id"]))
    _demo_step(19, "Final incident report", str(rep.relative_to(ROOT)))
    f = exercise(p, "SCN-42", p.labels["scenarios"]["SCN-42"])
    _demo_step(20, "Failure scenario (SCN-42): response cannot be verified",
               f"job state={f['job']['state']}; rollback={f['job']['rollback']}; outcome={f['outcome']}; "
               f"incident state={f['incident_state']}")
    (ROOT / "reports" / "demo_failure_report.md").write_text(incident_report_markdown(p, f["incident_id"]))
    print(f"\nDemo complete. User under attack: {user}. Verification class: SIMULATED.")
    return 0 if res["outcome"] == "resolved" and f["incident_state"] == "escalated" else 1


def cmd_run(a, script) -> int:
    return subprocess.call([sys.executable, str(ROOT / script), *a.extra])  # noqa: S603 - fixed project script


def cmd_backup(a) -> int:
    from backend.common.util import sha256_file
    from backend.response.workflows import run_workflow
    from backend.storage.db import Database
    p = _boot()
    inc = p.incidents.list(limit=1)[0]["incident_id"]
    rec = run_workflow(p, "SOAR-19", "inv.alex", {"investigator"}, incident_id=inc)
    out = ROOT / "reports" / "backup"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    p.db.backup_to(out / "nexus_backup.sqlite")
    shutil.copytree(p.evidence.store, out / "evidence_store")
    n_inc = len(p.incidents.list(limit=10000))
    n_ev = len(p.evidence.list())
    print(json.dumps({"backup": str(out.relative_to(ROOT)), "incidents": n_inc, "evidence": n_ev}))
    if a.restore:
        tmp = Path(tempfile.mkdtemp(prefix="nexus-restore-"))
        db = Database.restore_from(out / "nexus_backup.sqlite", tmp / "restored.sqlite")
        r_inc = db.query("SELECT COUNT(*) n FROM incidents")[0]["n"]
        rows = db.query("SELECT evidence_id, sha256 FROM evidence")
        ok = all(sha256_file(out / "evidence_store" / f"{r['evidence_id']}.bin") == r["sha256"] for r in rows)
        res = {"restored_incidents": r_inc, "matches_source": r_inc == n_inc, "evidence_records": len(rows),
               "evidence_hashes_verified": ok, "sample_evidence": rec["evidence_id"]}
        (ROOT / "reports" / "backup_restore_result.json").write_text(json.dumps(res, indent=2))
        print(json.dumps(res))
        return 0 if res["matches_source"] and ok else 1
    return 0


def cmd_containers(a) -> int:
    rt = shutil.which("podman") or shutil.which("docker")
    if not rt:
        print(f"BLOCKED: profile '{a.profile}' needs Podman or Docker (compose.yaml). None found on this host.")
        return BLOCKED
    if a.action == "down":
        return subprocess.call([rt, "compose", "-p", "cyberops-nexus", "down", "-v"])  # noqa: S603 - fixed args; project-scoped
    return subprocess.call([rt, "compose", "-p", "cyberops-nexus", "--profile", a.profile, "up", "-d"])  # noqa: S603 - profile from argparse


EXCLUDE_DIRS = {"__pycache__", ".pytest_cache", ".ruff_cache", "node_modules", ".venv", "venv", "work", "backup"}


def cmd_package(a) -> int:
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    zpath = dist / "CyberOps_Nexus_Complete.zip"
    if zpath.exists():
        zpath.unlink()
    n = 0
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for f in sorted(ROOT.rglob("*")):
            rel = f.relative_to(ROOT)
            if f.is_dir() or rel.parts[0] in ("dist",) or set(rel.parts) & EXCLUDE_DIRS or f.suffix in (".pyc", ".coverage"):
                continue
            if f.name in (".coverage", "nexus.db") or f.name.endswith((".sqlite", ".sqlite-wal", ".sqlite-shm")):
                continue
            z.write(f, Path("CyberOps-Nexus") / rel)
            n += 1
    digest = hashlib.sha256(zpath.read_bytes()).hexdigest()
    (dist / "CyberOps_Nexus_Complete.zip.sha256").write_text(f"{digest}  CyberOps_Nexus_Complete.zip\n")
    # integrity + clean extraction + startup test
    with zipfile.ZipFile(zpath) as z:
        bad = z.testzip()
    tmp = Path(tempfile.mkdtemp(prefix="nexus-extract-"))
    with zipfile.ZipFile(zpath) as z:
        z.extractall(tmp)
    root = tmp / "CyberOps-Nexus"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    doctor = subprocess.run([sys.executable, "cli/nexus.py", "doctor"], cwd=root, capture_output=True, text=True, env=env)
    smoke = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/detection", "tests/unit",
                            "tests/security"], cwd=root, capture_output=True, text=True, env=env)
    res = {"zip": str(zpath), "files": n, "bytes": zpath.stat().st_size, "sha256": digest, "zip_testzip": bad or "ok",
           "clean_extraction": str(tmp), "doctor_rc": doctor.returncode, "startup_tests": smoke.stdout.strip().splitlines()[-1]
           if smoke.stdout.strip() else smoke.stderr[-300:], "startup_tests_rc": smoke.returncode}
    (dist / "package_verification.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))
    return 0 if bad is None and doctor.returncode == 0 and smoke.returncode == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(prog="nexus")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("doctor")
    sp.add_parser("seed")
    pp = sp.add_parser("pipeline")
    pp.add_argument("stage", choices=["ingest", "detect", "correlate", "all"])
    sp.add_parser("hunt")
    sp.add_parser("demo")
    for name in ("evaluate", "gen-docs", "export-sigma"):
        x = sp.add_parser(name)
        x.add_argument("extra", nargs="*")
    b = sp.add_parser("backup")
    b.add_argument("--restore", action="store_true")
    c = sp.add_parser("containers")
    c.add_argument("action", choices=["up", "down"])
    c.add_argument("--profile", default="local_soc", choices=["local_core", "local_soc"])
    sp.add_parser("package")
    sv = sp.add_parser("serve")
    sv.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    if a.cmd == "serve":
        import uvicorn

        from backend.api.app import create_app
        print("Bootstrapping simulation platform (≈3 s)...")
        uvicorn.run(create_app(_boot()), host="127.0.0.1", port=a.port)  # loopback only by default
        return 0
    return {"doctor": cmd_doctor, "seed": cmd_seed, "pipeline": cmd_pipeline, "hunt": cmd_hunt, "demo": cmd_demo,
            "evaluate": lambda a: cmd_run(a, "evaluation/run_evaluation.py"),
            "gen-docs": lambda a: cmd_run(a, "scripts/gen_docs.py"),
            "export-sigma": lambda a: cmd_run(a, "scripts/export_sigma.py"),
            "backup": cmd_backup, "containers": cmd_containers, "package": cmd_package}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())

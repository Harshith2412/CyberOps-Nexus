import json
import shutil
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.common.util import ROOT, sha256_file
from backend.storage.db import Database
from lab.simulator.generate import build_dataset


def H(t):
    return {"Authorization": f"Bearer {t}"}


def test_dataset_is_deterministic():
    a, b = build_dataset(1337, "dev"), build_dataset(1337, "dev")
    assert json.dumps(a["labels"], sort_keys=True) == json.dumps(b["labels"], sort_keys=True)
    assert len(a["envelopes"]) == len(b["envelopes"]) and a["envelopes"][100] == b["envelopes"][100]


def test_labels_are_not_part_of_detection_input():
    ds = build_dataset(1337, "dev")
    blob = json.dumps(ds["envelopes"][:5000])
    assert "SCN-" not in blob and "expected_rules" not in blob and "HB-" not in blob


def test_dataset_size_targets():
    ds = build_dataset(9001, "heldout")
    assert len(ds["envelopes"]) >= 25000
    assert len(ds["labels"]["scenarios"]) == 42 and len(ds["labels"]["hard_benign"]) == 50


def test_platform_end_to_end_detects_and_creates_incidents(sim_platform):
    p = sim_platform
    assert p.pipeline.stats.accepted >= 25000 and len(p.engine.alerts) > 40
    assert p.incidents.list(limit=1000)
    assert p.pipeline.stats.dead_lettered > 0  # injected malformed records were isolated


def test_demo_chain_correlation(sim_platform):
    rules = {a["rule_id"] for a in sim_platform.engine.alerts.values() if "jamal.reed" in a["entities"].get("user_id", [])}
    assert {"NX-A-003", "NX-A-005", "NX-A-008", "NX-J-091"} <= rules


@pytest.mark.parametrize("hunt_id", ["HUNT-ID-01", "HUNT-NET-02", "HUNT-MS-02", "HUNT-K8S-01"])
def test_hunts_execute_over_event_store(sim_platform, hunt_id):
    c = TestClient(create_app(sim_platform))
    r = c.post(f"/api/v1/hunts/{hunt_id}/run", headers=H("sim-investigator")).json()
    assert r["matched_events"] > 0


def test_thirty_hunts_with_required_fields(sim_platform):
    assert len(sim_platform.hunts) >= 30
    cats = {}
    for h in sim_platform.hunts:
        cats[h["category"]] = cats.get(h["category"], 0) + 1
    assert cats["identity"] >= 5 and cats["endpoint"] >= 5 and cats["network"] >= 5 and cats["cloud"] >= 5
    assert cats["kubernetes"] >= 3 and cats["application"] >= 3 and cats["multi_source"] >= 4


def test_api_dashboard_endpoints(sim_platform):
    c = TestClient(create_app(sim_platform))
    for path in ("/api/v1/metrics", "/api/v1/detections", "/api/v1/correlations", "/api/v1/indicators",
                 "/api/v1/playbooks", "/api/v1/workflows", "/api/v1/integrations", "/api/v1/vulnerabilities", "/"):
        assert c.get(path, headers=H("sim-admin")).status_code == 200, path
    prom = c.get("/api/v1/metrics/prometheus", headers=H("sim-admin")).text
    assert "nexus_alerts " in prom


def test_api_operation_count():
    app = create_app(platform=object())
    ops = [(r.path, m) for r in app.routes for m in getattr(r, "methods", []) if r.path.startswith("/api/v1")]
    assert len(ops) >= 40


def test_backup_and_restore_preserves_records_and_evidence(sim_platform, tmpdir_path):
    from backend.response.workflows import run_workflow
    p = sim_platform
    inc = p.incidents.list(limit=1)[0]["incident_id"]
    rec = run_workflow(p, "SOAR-19", "inv.alex", {"investigator"}, incident_id=inc)
    p.db.backup_to(tmpdir_path / "backup.sqlite")
    shutil.copytree(p.evidence.store, tmpdir_path / "evidence_backup")
    restored = Database.restore_from(tmpdir_path / "backup.sqlite", tmpdir_path / "restored.sqlite")
    rows = restored.query("SELECT COUNT(*) n FROM incidents")[0]["n"]
    assert rows == len(p.incidents.list(limit=10000))
    assert sha256_file(tmpdir_path / "evidence_backup" / f"{rec['evidence_id']}.bin") == rec["sha256"]


def test_workflow_catalog_has_22_entries():
    from backend.response.workflows import WORKFLOWS
    assert len(WORKFLOWS) == 22 and sum(w["kind"] == "approval_required" for w in WORKFLOWS.values()) == 10


def test_playbooks_complete():
    import yaml
    files = sorted((ROOT / "playbooks").glob("IR-*.yaml"))
    assert len(files) == 20
    for f in files:
        d = yaml.safe_load(f.read_text())
        assert len([k for k in d if k[0].isdigit()]) == 15


def test_sigma_export_validates_with_pysigma():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "export_sigma.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["validated"] > 0

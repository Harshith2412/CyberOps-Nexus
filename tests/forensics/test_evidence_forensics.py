import json
import os
import stat
import zipfile

import pytest

from backend.common.util import ROOT, sha256_bytes
from backend.evidence.service import EvidenceError, EvidenceService
from backend.forensics import analysis as fa
from backend.storage.db import Database

FX = ROOT / "lab" / "forensic-fixtures"


@pytest.fixture
def ev(tmpdir_path):
    events = []
    s = EvidenceService(Database(tmpdir_path / "e.sqlite"), tmpdir_path / "store", clock=lambda: 1_800_000_000.0,
                        emit_event=events.append)
    s.events = events
    return s


def coll(ev, content=b"log line\n", roles={"investigator"}, etype="log_extract"):
    return ev.collect(incident_id="INC-1", asset_id=None, evidence_type=etype, collection_method="test", collector="inv.alex",
                      roles=roles, source_reference="unit", content=content)


def test_collect_hashes_and_records_custody(ev):
    r = coll(ev)
    assert r["sha256"] == sha256_bytes(b"log line\n") and r["file_size"] == 9
    assert [c["action"] for c in ev.custody(r["evidence_id"])] == ["collected"]


def test_storage_is_read_only(ev):
    r = coll(ev)
    mode = os.stat(ev.store / f"{r['evidence_id']}.bin").st_mode
    assert not mode & stat.S_IWUSR


def test_verify_detects_tampering_and_emits_event(ev):
    r = coll(ev)
    p = ev.store / f"{r['evidence_id']}.bin"
    os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
    p.write_bytes(b"altered")
    v = ev.verify(r["evidence_id"], "auditor.lee")
    assert not v["valid"] and ev.events[-1]["event_type"] == "evidence_integrity_failed"


def test_verify_detects_deletion(ev):
    r = coll(ev)
    p = ev.store / f"{r['evidence_id']}.bin"
    os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
    p.unlink()
    assert ev.verify(r["evidence_id"], "x")["actual"] is None


@pytest.mark.parametrize("roles", [{"analyst"}, {"approver"}, set()])
def test_unauthorized_roles_cannot_collect(ev, roles):
    with pytest.raises(PermissionError):
        coll(ev, roles=roles)


def test_unauthorized_roles_cannot_read(ev):
    r = coll(ev)
    with pytest.raises(PermissionError):
        ev.get(r["evidence_id"], "ana", {"analyst"})


@pytest.mark.parametrize("content,etype", [(b"", "log_extract"), ("str", "log_extract"), (b"x", "../../etc/passwd")])
def test_invalid_evidence_rejected(ev, content, etype):
    with pytest.raises(EvidenceError):
        coll(ev, content=content, etype=etype)


def test_access_and_transfer_recorded(ev):
    r = coll(ev)
    ev.get(r["evidence_id"], "auditor.lee", {"auditor"})
    ev.transfer(r["evidence_id"], "inv.alex", {"investigator"}, "inv.morgan", "shift handover")
    assert [c["action"] for c in ev.custody(r["evidence_id"])] == ["collected", "accessed", "transferred"]


def test_analysis_copy_is_read_only_and_identical(ev):
    r = coll(ev)
    cp = ev.analysis_copy(r["evidence_id"], "inv.alex", {"investigator"})
    assert sha256_bytes(cp.read_bytes()) == r["sha256"] and not os.stat(cp).st_mode & stat.S_IWUSR


def test_export_bundle_with_manifest(ev, tmpdir_path):
    r1, r2 = coll(ev, b"a"), coll(ev, b"b")
    out = ev.export([r1["evidence_id"], r2["evidence_id"]], tmpdir_path / "b.zip", "inv.alex", {"investigator"})
    with zipfile.ZipFile(out["bundle"]) as z:
        man = z.read("evidence_manifest.sha256").decode()
    assert r1["sha256"] in man and r2["sha256"] in man


def test_export_refuses_tampered_evidence(ev, tmpdir_path):
    r = coll(ev)
    p = ev.store / f"{r['evidence_id']}.bin"
    os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
    p.write_bytes(b"x")
    with pytest.raises(EvidenceError):
        ev.export([r["evidence_id"]], tmpdir_path / "c.zip", "inv.alex", {"investigator"})


def test_vol3_fixture_parse_and_anomalies():
    procs = fa.parse_vol3_pslist(json.loads((FX / "vol3_pslist.json").read_text()))
    assert {p["name"] for p in procs} >= {"winword.exe", "powershell.exe"}
    f = fa.process_tree_anomalies(procs, {("winword.exe", "powershell.exe")})
    assert {x["type"] for x in f} == {"suspicious_parent_child", "orphan_process"}


def test_bodyfile_parse_marks_deleted():
    rows = fa.parse_bodyfile((FX / "fls_bodyfile.txt").read_text())
    assert any(r["deleted"] and r["path"] == "/tmp/.cache/x.sh" for r in rows)


def test_plaso_parse():
    rows = fa.parse_plaso_jsonl((FX / "plaso.jsonl").read_text())
    assert rows[0]["time"].startswith("2026-11-03")


@pytest.mark.parametrize("bad", [[{"x": 1}], "nope"])
def test_bad_tool_output_rejected(bad):
    with pytest.raises((fa.ForensicParseError, TypeError, AttributeError)):
        fa.parse_vol3_pslist(bad) if isinstance(bad, list) else fa.parse_bodyfile(bad)


def test_yara_live_classification():
    reg = fa.SampleRegistry(ROOT / "detections" / "yara" / "nexus_lab.yar")
    bf = ROOT / "lab" / "benign-fixtures"
    a = reg.register("benign_marker.txt", (bf / "benign_marker.txt").read_bytes(), "inv.alex", True)
    b = reg.register("plain.txt", (bf / "plain.txt").read_bytes(), "inv.alex", True)
    c = reg.register("script_fixture.txt", (bf / "script_fixture.txt").read_bytes(), "inv.alex", True)
    assert a["classification"] == "flagged" and b["classification"] == "no_match"
    assert [m["rule"] for m in c["yara"]] == ["NEXUS_Suspicious_Script_Pattern"]


def test_dynamic_analysis_disabled_and_undeclared_samples_refused():
    reg = fa.SampleRegistry(ROOT / "detections" / "yara" / "nexus_lab.yar")
    with pytest.raises(PermissionError):
        reg.register("x.bin", b"MZ....", "inv", declared_benign=False)
    with pytest.raises(PermissionError):
        reg.detonate("00")


def test_cape_report_ingest_adds_low_confidence_indicators(ctx):
    reg = fa.SampleRegistry(ROOT / "detections" / "yara" / "nexus_lab.yar")
    rep = reg.ingest_sandbox_report(json.loads((FX / "cape_report.json").read_text()), ctx.ti, 1_800_000_000.0)
    ind = ctx.ti.indicators["domain:fixture-download.example"]
    assert rep["indicators_added"] == 2 and ind.confidence == 40
    assert not ctx.ti.may_authorize_containment(ind, 1_800_000_000.0)[0]


def test_timeline_keeps_event_and_ingestion_time_separate():
    tl = fa.build_timeline([{"event_id": "e1", "event_time": "2026-11-03T10:00:00.000Z", "ingestion_time": "2026-11-03T10:05:00.000Z",
                             "event_category": "authentication", "event_type": "logon"}], [], [], [])
    assert tl[0]["time"] != tl[0]["ingestion_time"]


def test_file_metadata_types():
    assert fa.file_metadata("a", b"MZ\x90\x00")["type"] == "pe_executable"
    assert fa.file_metadata("../../evil", b"hello world")["name"] == ".._.._evil"

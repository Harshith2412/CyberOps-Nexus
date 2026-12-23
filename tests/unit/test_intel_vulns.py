
import pytest

from backend.intelligence.service import IndicatorError, IntelService
from backend.vulnerabilities.service import VulnError
from lab.simulator.generate import Sim

NOW = 1_800_000_000.0


@pytest.fixture
def ti():
    return IntelService()


def test_upsert_normalises_and_dedupes(ti):
    ti.upsert("domain", "Evil.Example.", 60, "a", NOW)
    ti.upsert("domain", "evil.example", 60, "b", NOW + 10)
    assert len(ti.indicators) == 1 and ti.indicators["domain:evil.example"].sources == ["a", "b"]


def test_conflicting_sources_averaged_not_maxed(ti):
    ti.upsert("ip", "198.51.100.1", 20, "a", NOW)
    i = ti.upsert("ip", "198.51.100.1", 100, "b", NOW)
    assert i.confidence == 60 and i.conflicts


def test_same_source_update_replaces(ti):
    ti.upsert("ip", "198.51.100.1", 20, "a", NOW)
    assert ti.upsert("ip", "198.51.100.1", 90, "a", NOW).confidence == 90


@pytest.mark.parametrize("t,v", [("ip", "300.1.1.1"), ("domain", "no_tld"), ("sha256", "abc"), ("url", "ftp://x"), ("x", "y")])
def test_invalid_indicators_rejected(ti, t, v):
    with pytest.raises(IndicatorError):
        ti.upsert(t, v, 50, "a", NOW)


def test_expiry_and_purge(ti):
    ti.upsert("ip", "198.51.100.2", 90, "a", NOW, expires=NOW + 10)
    assert ti.lookup("ip", "198.51.100.2", NOW) and not ti.lookup("ip", "198.51.100.2", NOW + 11)
    assert ti.purge_stale(NOW + 11) == 1


def test_confidence_threshold_lookup(ti):
    ti.upsert("ip", "198.51.100.3", 30, "a", NOW)
    assert ti.lookup("ip", "198.51.100.3", NOW, min_confidence=50) is None


@pytest.mark.parametrize("conf,exp_offset,ok", [(90, 100, True), (79, 100, False), (95, -1, False)])
def test_containment_gate(ti, conf, exp_offset, ok):
    i = ti.upsert("ip", "198.51.100.4", conf, "a", NOW - 50, expires=NOW + exp_offset)
    assert ti.may_authorize_containment(i, NOW)[0] is ok


def test_revoked_indicator_inactive(ti):
    ti.upsert("ip", "198.51.100.5", 90, "a", NOW)
    ti.revoke("ip:198.51.100.5")
    assert ti.lookup("ip", "198.51.100.5", NOW) is None


def test_misp_and_stix_import():
    feeds = Sim(1, "dev").intel_feeds()
    ti = IntelService()
    assert ti.import_misp_event(feeds["misp"]) == 3
    assert ti.import_stix_bundle(feeds["stix"]) == 3
    d = ti.indicators["domain:c2-beacon.example"]
    assert len(d.sources) == 2 and d.conflicts  # MISP 90 vs STIX 70


def test_enrich_values_reports_freshness(ti):
    ti.upsert("ip", "198.51.100.6", 90, "a", NOW - 7200)
    hits = ti.enrich_values({"destination_ip": "198.51.100.6"}, NOW)
    assert hits[0]["fresh_hours"] == 2.0


def test_vuln_import_dedup_and_asset_association(ctx):
    r = Sim(1, "dev").vuln_reports()
    assert ctx.vulns.import_nuclei_jsonl(r["nuclei"]) == 2  # informational findings are tracked too
    assert {f.severity for f in ctx.vulns.findings.values() if f.source == "nuclei"} >= {"high", "info"}
    n_before = len(ctx.vulns.findings)
    ctx.vulns.import_nuclei_jsonl(r["nuclei"])
    assert len(ctx.vulns.findings) == n_before
    assert ctx.vulns.import_greenbone_xml(r["greenbone_xml"], r["scanned_at"]) == 2


def test_greenbone_xxe_rejected(ctx):
    with pytest.raises(VulnError):
        ctx.vulns.import_greenbone_xml('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><report/>', "2026-11-01T00:00:00Z")


def test_closure_requires_evidence_and_reopens_on_regression(ctx):
    fid = next(iter(ctx.vulns.findings))
    with pytest.raises(VulnError):
        ctx.vulns.close_with_evidence(fid, None, "admin")
    ctx.vulns.close_with_evidence(fid, "rescan-123", "admin")
    assert ctx.vulns.findings[fid].status == "remediated"
    f = ctx.vulns.findings[fid]
    ctx.vulns._add("srv-app-01", f.title, f.cve, f.cvss, "nuclei", f.last_seen + 10)
    assert ctx.vulns.findings[fid].status == "open"


def test_expired_exception_emits_event(ctx):
    fid = next(iter(ctx.vulns.findings))
    ctx.vulns.grant_exception(fid, "admin", until=NOW, reason="compensating control")
    assert ctx.vulns.expired_exception_events(NOW - 1) == []
    evs = ctx.vulns.expired_exception_events(NOW + 1)
    assert evs and evs[0]["event_type"] == "exception_expired"


def test_unmatched_hosts_tracked(ctx):
    ctx.vulns.import_nuclei_jsonl([{"host": "unknown-host", "timestamp": "2026-11-01T00:00:00Z",
                                    "info": {"name": "x", "severity": "high"}}])
    assert ctx.vulns.unmatched

import json

import pytest

from backend.common.util import TimeParseError, parse_time
from backend.ingestion.pipeline import IngestionPipeline, SinkError, redact
from lab.simulator.raw import Raw, env

R = Raw()
T = parse_time("2026-11-02T14:00:00Z")


@pytest.fixture
def pipe(ctx, tmpdir_path):
    return IngestionPipeline(enricher=ctx.enrich, dlq_path=tmpdir_path / "dlq.jsonl")


@pytest.mark.parametrize("envelope,category", [
    (R.logon(T, "DC-01", "alice.ng", "10.10.0.11", ok=False), "authentication"),
    (R.sysmon_proc(T, "WS-ENG-01", "alice.ng", "C:\\x\\chrome.exe", "C:\\Windows\\explorer.exe", sha="a" * 64), "process"),
    (R.sysmon_reg(T, "WS-ENG-01", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"), "configuration"),
    (R.linux(T, "srv-app-01", "sshd", "Failed password for bob from 1.2.3.4 port 22 ssh2"), "authentication"),
    (R.linux(T, "srv-app-01", "sudo", "  bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id"), "process"),
    (R.zconn(T, "10.10.0.11", "10.20.0.11", 445), "network"),
    (R.zdns(T, "10.10.0.11", "www.github.com"), "dns"),
    (R.fw(T, "deny", "10.30.0.19", "10.10.0.22", 445), "network"),
    (R.ct(T, "PutBucketAcl", "alice.ng", params={"bucketName": "b"}), "cloud"),
    (R.k8s(T, "create", "pods", "prod", "p", "u", images=["img:1"], privileged=True), "kubernetes"),
    (R.app(T, "hr-portal", "/api/v1/login", "alice.ng", "10.10.0.11", 401, event="login_failed"), "application"),
    (R.vpn(T, "alice.ng", "192.0.2.1", "RO"), "authentication"),
    (R.falco(T, "Terminal shell in container", "prod", "payments-api", "bash", "img"), "container"),
    (R.tetragon(T, "prod", "payments-api", "/bin/sh", "/usr/bin/java", "img"), "container"),
    (R.cowrie(T, "203.0.113.200", "root"), "honeypot"),
    (R.wazuh_fim(T, "srv-web-01", "/var/www/html/index.php"), "file"),
    (env("suricata", {"timestamp": "2026-11-02T14:00:00Z", "event_type": "alert", "src_ip": "10.10.0.11", "src_port": 1,
                      "dest_ip": "198.51.100.66", "dest_port": 443, "proto": "TCP",
                      "alert": {"signature": "x", "severity": 1, "signature_id": 1}}), "network"),
    (env("osquery", {"name": "processes", "hostIdentifier": "WS-ENG-01", "unixTime": 1793628000,
                     "columns": {"name": "nc.exe", "path": "C:\\nc.exe", "pid": "10"}}), "process"),
])
def test_each_parser_produces_valid_normalized_event(pipe, envelope, category):
    ev = pipe.ingest_one(envelope)
    assert ev is not None, pipe.dlq
    assert ev["event_category"] == category
    assert ev["raw_event_reference"] and ev["schema_version"] == "1.0"


def test_duplicate_events_are_dropped(pipe):
    e = R.logon(T, "DC-01", "alice.ng", "10.10.0.11")
    assert pipe.ingest_one(e) and pipe.ingest_one(dict(e)) is None
    assert pipe.stats.duplicates == 1


@pytest.mark.parametrize("bad,reason", [
    ({"source": "nope", "raw": {}}, "unknown_source"),
    ({"source": "windows_security", "raw": {"EventID": 4625}}, "parse_error"),
    ({"source": "windows_security", "raw": {"EventID": 9999, "TimeCreated": "2026-11-02T14:00:00Z", "Computer": "x"}}, "parse_error"),
    ({"source": "cloudtrail", "raw": {"eventTime": "yesterday", "eventName": "X"}}, "parse_error"),
    ({"source": "zeek_conn", "raw": {"ts": 1793628000, "id.orig_h": "999.1.1.1", "id.resp_h": "10.0.0.1"}}, "schema_violation"),
    ({"source": "nexus", "raw": {"event_time": "2026-11-02T14:00:00Z", "event_category": "bogus", "event_type": "x"}}, "schema_violation"),
    ({"source": "nexus", "raw": {"event_time": "2026-11-02T14:00:00Z", "event_category": "network", "event_type": "c",
                                 "source_ip": "10.0.0.1", "destination_ip": "10.0.0.2", "destination_port": 70000}}, "schema_violation"),
    ({"source": "nexus", "raw": {"event_time": "2026-11-02T14:00:00Z", "event_category": "authentication",
                                 "event_type": "logon", "user_id": "x"}}, "schema_violation"),
    ({"source": "app", "raw": "not-a-dict"}, "malformed_envelope"),
])
def test_invalid_events_are_isolated_in_dlq(pipe, tmpdir_path, bad, reason):
    assert pipe.ingest_one(bad) is None
    assert pipe.dlq[-1]["reason"] == reason
    lines = (tmpdir_path / "dlq.jsonl").read_text().splitlines()
    assert json.loads(lines[-1])["reason"] == reason


def test_redaction_of_secrets():
    out = redact({"password": "hunter2", "nested": {"api_key": "k"}, "msg": "login token=abc123 ok", "x": [{"secret": 1}]})
    assert out["password"] == "[REDACTED]" and out["nested"]["api_key"] == "[REDACTED]"
    assert "abc123" not in out["msg"] and out["x"][0]["secret"] == "[REDACTED]"


def test_redaction_applied_before_dlq_persistence(pipe, tmpdir_path):
    pipe.ingest_one({"source": "nexus", "raw": {"event_time": "bad", "event_category": "x", "event_type": "x",
                                                "password": "hunter2"}})
    assert "hunter2" not in (tmpdir_path / "dlq.jsonl").read_text()


@pytest.mark.parametrize("value,expected", [
    ("2026-11-02T14:00:00Z", 1793628000.0), ("2026-11-02T09:00:00-05:00", 1793628000.0),
    (1793628000, 1793628000.0), (1793628000000, 1793628000.0), ("1793628000", 1793628000.0)])
def test_timestamp_normalization(value, expected):
    assert parse_time(value) == expected


@pytest.mark.parametrize("value", ["", None, "not a date", -5, True, "2026-13-45T00:00:00Z", 9e12 * 1000])
def test_invalid_timestamps_rejected(value):
    with pytest.raises(TimeParseError):
        parse_time(value)


def test_rate_limiting_dead_letters_excess(ctx):
    p = IngestionPipeline(enricher=ctx.enrich, rate_limits={"zeek_dns": (0.0001, 3)})
    out = [p.ingest_one(R.zdns(T + i, "10.10.0.11", f"a{i}.github.com")) for i in range(5)]
    assert sum(o is not None for o in out) == 3 and p.stats.rate_limited == 2


def test_sink_retry_then_success(ctx):
    calls = {"n": 0}

    def sink(ev):
        calls["n"] += 1
        if calls["n"] < 3:
            raise SinkError("down")
    p = IngestionPipeline(enricher=ctx.enrich, sink=sink, max_sink_retries=3)
    assert p.ingest_one(R.zdns(T, "10.10.0.11", "a.github.com")) is not None
    assert p.stats.sink_retries == 2


def test_sink_failure_exhausts_retries_to_dlq(ctx):
    def sink(ev):
        raise SinkError("storage unavailable")
    p = IngestionPipeline(enricher=ctx.enrich, sink=sink, max_sink_retries=2)
    assert p.ingest_one(R.zdns(T, "10.10.0.11", "b.github.com")) is None
    assert p.dlq[-1]["reason"] == "sink_failure"


def test_enrichment_adds_asset_and_zone(pipe):
    ev = pipe.ingest_one(R.zconn(T, "10.10.0.11", "52.1.1.10", 443))
    assert ev["hostname"] == "WS-ENG-01" and ev["network_zone"] == "corp" and ev["destination_zone"] == "internet"
    assert ev["asset_criticality"] in ("low", "medium", "high", "critical")

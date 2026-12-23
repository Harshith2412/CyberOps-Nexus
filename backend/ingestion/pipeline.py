"""Ingestion pipeline: parse -> redact -> fingerprint/dedup -> enrich -> validate -> sink (with retries).

Invalid records are isolated into a persistent dead-letter queue (JSONL) with the failure reason.
"""
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from backend.common.util import TimeParseError, canonical_json, iso, parse_time, sha256_bytes, stable_id
from backend.ingestion.parsers import PARSERS, ParseError
from backend.normalization.schema import SCHEMA_VERSION, validate

SENSITIVE_KEYS = re.compile(r"(pass(word)?|secret|token|api[_-]?key|authorization|private[_-]?key|session[_-]?cookie)", re.I)
SENSITIVE_INLINE = re.compile(r"((?:password|passwd|pwd|token|secret|api_key)\s*[=:]\s*)([^\s&,;]+)", re.I)
REDACTED = "[REDACTED]"


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: (REDACTED if SENSITIVE_KEYS.search(k) and not isinstance(v, (dict, list)) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return SENSITIVE_INLINE.sub(lambda m: m.group(1) + REDACTED, obj)
    return obj


class TokenBucket:
    def __init__(self, rate_per_sec: float, burst: int, clock: Callable[[], float] = time.monotonic):
        self.rate, self.burst, self.clock = rate_per_sec, burst, clock
        self.tokens = float(burst)
        self.last = clock()

    def allow(self) -> bool:
        now = self.clock()
        self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class SinkError(Exception):
    pass


@dataclass
class IngestStats:
    received: int = 0
    accepted: int = 0
    duplicates: int = 0
    dead_lettered: int = 0
    rate_limited: int = 0
    sink_retries: int = 0
    by_reason: dict[str, int] = field(default_factory=dict)


class IngestionPipeline:
    def __init__(self, enricher: Callable[[dict], dict] | None = None, dlq_path: Path | None = None,
                 sink: Callable[[dict], None] | None = None, rate_limits: dict[str, tuple[float, int]] | None = None,
                 max_sink_retries: int = 3, clock: Callable[[], float] = time.time):
        self.enricher = enricher
        self.dlq_path = dlq_path
        self.sink = sink
        self.max_sink_retries = max_sink_retries
        self.clock = clock
        self.seen: set[str] = set()
        self.stats = IngestStats()
        self.dlq: list[dict] = []
        self.buckets = {s: TokenBucket(r, b) for s, (r, b) in (rate_limits or {}).items()}

    # ------------------------------------------------------------------
    def _dead_letter(self, envelope: dict, reason: str, detail: str) -> None:
        self.stats.dead_lettered += 1
        self.stats.by_reason[reason] = self.stats.by_reason.get(reason, 0) + 1
        rec = {"reason": reason, "detail": detail, "source": envelope.get("source"),
               "dead_lettered_at": iso(self.clock()), "envelope": redact(envelope)}
        self.dlq.append(rec)
        if self.dlq_path:
            self.dlq_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.dlq_path, "a") as fh:
                fh.write(json.dumps(rec, default=str) + "\n")

    def ingest_one(self, envelope: dict) -> dict | None:
        self.stats.received += 1
        source = envelope.get("source")
        raw = envelope.get("raw")
        if source not in PARSERS or not isinstance(raw, dict):
            self._dead_letter(envelope, "unknown_source" if source not in PARSERS else "malformed_envelope",
                              f"source={source!r}")
            return None
        bucket = self.buckets.get(source)
        if bucket and not bucket.allow():
            self.stats.rate_limited += 1
            self._dead_letter(envelope, "rate_limited", f"source {source} exceeded its ingestion rate")
            return None
        raw = redact(raw)
        fingerprint = stable_id("ev", source, canonical_json(raw))
        if fingerprint in self.seen:
            self.stats.duplicates += 1
            return None
        try:
            ev = PARSERS[source](raw)
        except (ParseError, TimeParseError, KeyError, ValueError, TypeError, AttributeError) as exc:
            self._dead_letter(envelope, "parse_error", str(exc))
            return None
        ev = {k: v for k, v in ev.items() if v not in (None, "")}
        ev.setdefault("event_id", fingerprint)
        ev["schema_version"] = ev.get("schema_version", SCHEMA_VERSION)
        ev["event_source"] = ev.get("event_source", source)
        ev["ingestion_time"] = iso(self.clock())
        ev["raw_event_reference"] = sha256_bytes(canonical_json(raw).encode())
        ev["verification_class"] = envelope.get("verification_class", ev.get("verification_class", "SIMULATED"))
        if "attributes" in ev:
            ev["attributes"] = redact(ev["attributes"])
        try:
            ev["_ts"] = parse_time(ev.get("event_time"))
            ev["event_time"] = iso(ev["_ts"])
        except TimeParseError as exc:
            self._dead_letter(envelope, "invalid_timestamp", str(exc))
            return None
        if self.enricher:
            ev = self.enricher(ev)
        errors = validate(ev)
        if errors:
            self._dead_letter(envelope, "schema_violation", "; ".join(errors[:5]))
            return None
        if self.sink:
            for attempt in range(self.max_sink_retries + 1):
                try:
                    self.sink(ev)
                    break
                except SinkError as exc:
                    if attempt == self.max_sink_retries:
                        self._dead_letter(envelope, "sink_failure", str(exc))
                        return None
                    self.stats.sink_retries += 1
        self.seen.add(fingerprint)
        self.stats.accepted += 1
        return ev

    def ingest(self, envelopes: list[dict]) -> list[dict]:
        out = []
        for env in envelopes:
            ev = self.ingest_one(env)
            if ev is not None:
                out.append(ev)
        return out

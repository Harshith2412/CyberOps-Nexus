"""Persistence layer. SQLite is used for the Simulation/Local Core profiles in this build; the schema is
plain SQL (portable to PostgreSQL) and all queries are parameterised. PostgreSQL itself was NOT exercised
in this environment (no server available) — see docs/LIMITATIONS.md.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Any

MIGRATIONS = [
    # 001 initial schema
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT);
    CREATE TABLE IF NOT EXISTS incidents (
        incident_id TEXT PRIMARY KEY, title TEXT, state TEXT NOT NULL, severity TEXT, owner TEXT,
        created_at TEXT, updated_at TEXT, doc TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1);
    CREATE TABLE IF NOT EXISTS incident_timeline (
        id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT, at TEXT, actor TEXT, kind TEXT, detail TEXT);
    CREATE TABLE IF NOT EXISTS response_jobs (
        job_id TEXT PRIMARY KEY, idempotency_key TEXT UNIQUE, incident_id TEXT, operation TEXT, target TEXT,
        state TEXT, doc TEXT NOT NULL, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS evidence (
        evidence_id TEXT PRIMARY KEY, incident_id TEXT, sha256 TEXT, doc TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS custody (
        id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_id TEXT, at TEXT, actor TEXT, action TEXT, detail TEXT);
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, actor TEXT, roles TEXT, action TEXT, resource TEXT,
        outcome TEXT, correlation_id TEXT, detail TEXT);
    """,
    # 002 notifications + indices
    """
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, recipient TEXT, channel TEXT, subject TEXT, body TEXT);
    CREATE INDEX IF NOT EXISTS idx_jobs_target ON response_jobs(target, state);
    CREATE INDEX IF NOT EXISTS idx_timeline_inc ON incident_timeline(incident_id);
    """,
]


class StorageError(Exception):
    pass


class Database:
    def __init__(self, path: Path | str = ":memory:"):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL" if self.path != ":memory:" else "PRAGMA journal_mode=MEMORY")
        self.migrate()

    def migrate(self) -> int:
        with self.lock:
            self.conn.executescript(MIGRATIONS[0])
            done = {r[0] for r in self.conn.execute("SELECT version FROM schema_migrations")}
            applied = 0
            for i, sql in enumerate(MIGRATIONS, start=1):
                if i in done:
                    continue
                self.conn.executescript(sql)
                self.conn.execute("INSERT INTO schema_migrations(version, applied_at) VALUES (?, datetime('now'))", (i,))
                applied += 1
            return applied

    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self.lock:
            try:
                return self.conn.execute(sql, tuple(params))
            except sqlite3.Error as exc:
                raise StorageError(str(exc)) from exc

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        return [dict(r) for r in self.execute(sql, params).fetchall()]

    def transaction(self):
        return _Tx(self)

    def backup_to(self, dest: Path | str) -> None:
        with self.lock:
            target = sqlite3.connect(str(dest))
            self.conn.backup(target)
            target.close()

    @staticmethod
    def restore_from(src: Path | str, dest: Path | str) -> Database:
        shutil.copyfile(src, dest)
        return Database(dest)

    def close(self) -> None:
        self.conn.close()


class _Tx:
    def __init__(self, db: Database):
        self.db = db

    def __enter__(self) -> Database:
        self.db.lock.acquire()
        self.db.conn.execute("BEGIN IMMEDIATE")
        return self.db

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            self.db.conn.execute("ROLLBACK" if exc_type else "COMMIT")
        finally:
            self.db.lock.release()


def dumps(o: Any) -> str:
    return json.dumps(o, default=str, sort_keys=True)


def loads(s: str) -> Any:
    return json.loads(s)

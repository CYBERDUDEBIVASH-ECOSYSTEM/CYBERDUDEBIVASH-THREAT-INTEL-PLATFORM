"""Durable scheduler state (SQLite, WAL). A tick is stateless: everything it needs is here, so a sleep,
reboot or crash can never lose track of what is due, parked or already running."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = 1


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def parse_iso(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    return datetime.fromisoformat(s)


@dataclass
class JobState:
    job_id: str
    consecutive_failures: int = 0
    parked: bool = False
    parked_reason: str = ""
    next_attempt_after: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    last_status: str = ""
    last_started_at: Optional[datetime] = None
    last_finished_at: Optional[datetime] = None


_DDL = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL, trigger TEXT NOT NULL,
  started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '',
  steps TEXT NOT NULL DEFAULT '[]', host TEXT NOT NULL DEFAULT '', pid INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS runs_job ON runs(job_id, id DESC);
CREATE TABLE IF NOT EXISTS job_state (
  job_id TEXT PRIMARY KEY, consecutive_failures INTEGER NOT NULL DEFAULT 0, parked INTEGER NOT NULL DEFAULT 0,
  parked_reason TEXT NOT NULL DEFAULT '', next_attempt_after TEXT, last_success_at TEXT,
  last_status TEXT NOT NULL DEFAULT '', last_started_at TEXT, last_finished_at TEXT);
CREATE TABLE IF NOT EXISTS alerts (key TEXT PRIMARY KEY, severity TEXT NOT NULL, last_sent_at TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
"""


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=30000")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(_DDL)
        cur = self._db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if cur is None:
            self._db.execute("INSERT INTO meta(key,value) VALUES('schema_version',?)", (str(SCHEMA_VERSION),))
        elif int(cur["value"]) > SCHEMA_VERSION:
            raise RuntimeError(f"state db schema {cur['value']} is newer than this scheduler ({SCHEMA_VERSION})")

    def close(self) -> None:
        self._db.close()

    @contextmanager
    def _tx(self):
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield self._db
            self._db.execute("COMMIT")
        except BaseException:
            self._db.execute("ROLLBACK")
            raise

    def integrity_check(self) -> str:
        return str(self._db.execute("PRAGMA integrity_check").fetchone()[0])

    # ---- runs ----
    def start_run(self, job_id: str, trigger: str, now: datetime, host: str, pid: int) -> int:
        with self._tx() as db:
            cur = db.execute("INSERT INTO runs(job_id,trigger,started_at,status,host,pid) VALUES(?,?,?,?,?,?)",
                             (job_id, trigger, iso(now), "RUNNING", host, pid))
            run_id = int(cur.lastrowid)
            db.execute("INSERT INTO job_state(job_id) VALUES(?) ON CONFLICT(job_id) DO NOTHING", (job_id,))
            db.execute("UPDATE job_state SET last_started_at=?, last_status='RUNNING' WHERE job_id=?", (iso(now), job_id))
        return run_id

    def finish_run(self, run_id: int, status: str, reason: str, steps: List[Dict[str, Any]], now: datetime) -> None:
        with self._tx() as db:
            db.execute("UPDATE runs SET finished_at=?, status=?, reason=?, steps=? WHERE id=?",
                       (iso(now), status, reason[:2000], json.dumps(steps)[:60000], run_id))

    def record_skip(self, job_id: str, trigger: str, status: str, reason: str, now: datetime) -> None:
        with self._tx() as db:
            db.execute("INSERT INTO runs(job_id,trigger,started_at,finished_at,status,reason) VALUES(?,?,?,?,?,?)",
                       (job_id, trigger, iso(now), iso(now), status, reason[:2000]))

    def recent_runs(self, job_id: str, limit: int = 5) -> List[Dict[str, Any]]:
        rows = self._db.execute("SELECT id,trigger,started_at,finished_at,status,reason FROM runs WHERE job_id=? "
                                "ORDER BY id DESC LIMIT ?", (job_id, limit)).fetchall()
        return [dict(r) for r in rows]

    def last_steps(self, job_id: str) -> List[Dict[str, Any]]:
        """Compact per-step outcome of the latest finished run (what an operator needs to see)."""
        r = self._db.execute("SELECT steps FROM runs WHERE job_id=? AND finished_at IS NOT NULL AND steps != '[]' "
                             "ORDER BY id DESC LIMIT 1", (job_id,)).fetchone()
        if not r:
            return []
        try:
            return [{"id": x.get("id"), "outcome": x.get("outcome"), "detail": str(x.get("detail", ""))[:300]}
                    for x in json.loads(r["steps"])]
        except (ValueError, AttributeError):
            return []

    def stale_running(self, job_id: str) -> List[int]:
        return [r["id"] for r in self._db.execute("SELECT id FROM runs WHERE job_id=? AND status='RUNNING'", (job_id,))]

    # ---- job state ----
    def state(self, job_id: str) -> JobState:
        r = self._db.execute("SELECT * FROM job_state WHERE job_id=?", (job_id,)).fetchone()
        if r is None:
            return JobState(job_id)
        return JobState(job_id, r["consecutive_failures"], bool(r["parked"]), r["parked_reason"],
                        parse_iso(r["next_attempt_after"]), parse_iso(r["last_success_at"]), r["last_status"],
                        parse_iso(r["last_started_at"]), parse_iso(r["last_finished_at"]))

    def update_state(self, job_id: str, **fields: Any) -> None:
        allowed = {"consecutive_failures", "parked", "parked_reason", "next_attempt_after", "last_success_at",
                   "last_status", "last_started_at", "last_finished_at"}
        if set(fields) - allowed:
            raise ValueError(f"unknown state fields: {set(fields) - allowed}")
        cols, vals = [], []
        for k, v in fields.items():
            cols.append(f"{k}=?")
            vals.append(iso(v) if isinstance(v, datetime) else (int(v) if isinstance(v, bool) else v))
        with self._tx() as db:
            db.execute("INSERT INTO job_state(job_id) VALUES(?) ON CONFLICT(job_id) DO NOTHING", (job_id,))
            if cols:
                db.execute(f"UPDATE job_state SET {', '.join(cols)} WHERE job_id=?", (*vals, job_id))

    def force_due(self, job_id: str) -> None:
        """Make a job due immediately (used by the freshness watchdog). Parked jobs stay parked."""
        self.update_state(job_id, last_success_at=None, next_attempt_after=None)
        with self._tx() as db:
            db.execute("UPDATE job_state SET last_success_at=NULL, next_attempt_after=NULL WHERE job_id=?", (job_id,))

    # ---- alerts / kv ----
    def alert_row(self, key: str) -> Optional[Dict[str, Any]]:
        r = self._db.execute("SELECT * FROM alerts WHERE key=?", (key,)).fetchone()
        return dict(r) if r else None

    def alert_mark(self, key: str, severity: str, now: datetime) -> None:
        with self._tx() as db:
            db.execute("INSERT INTO alerts(key,severity,last_sent_at,count) VALUES(?,?,?,1) ON CONFLICT(key) DO UPDATE "
                       "SET severity=excluded.severity,last_sent_at=excluded.last_sent_at,count=count+1",
                       (key, severity, iso(now)))

    def alert_clear(self, key: str) -> None:
        with self._tx() as db:
            db.execute("DELETE FROM alerts WHERE key=?", (key,))

    def kv_set(self, key: str, value: Any, now: datetime) -> None:
        with self._tx() as db:
            db.execute("INSERT INTO kv(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE "
                       "SET value=excluded.value,updated_at=excluded.updated_at", (key, json.dumps(value), iso(now)))

    def kv_get(self, key: str) -> Optional[Any]:
        r = self._db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return json.loads(r["value"]) if r else None

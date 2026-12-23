"""Versioned, local SQLite storage for recorded runs and spans."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = 4
_INITIALIZE_LOCK = threading.RLock()


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        with _INITIALIZE_LOCK:
            initialize(connection)
    except BaseException:
        connection.close()
        raise
    return connection


@contextmanager
def connection(path: Path) -> Iterator[sqlite3.Connection]:
    """Open a short-lived connection and always release its file handle."""
    db = connect(path)
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize(connection: sqlite3.Connection) -> None:
    runs_exist = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='runs'"
    ).fetchone()
    if not runs_exist:
        _create_schema(connection)
        _create_policy_events(connection)
        _create_policy_lifecycle(connection)
        _create_reliability_indexes(connection)
        return

    columns = {row[1] for row in connection.execute("PRAGMA table_info(spans)")}
    run_sql = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='runs'"
    ).fetchone()[0]
    span_sql = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='spans'"
    ).fetchone()[0]
    if "attributes_json" in columns and "cancelled" in run_sql and "cancelled" in span_sql:
        _create_policy_events(connection)
        _create_policy_lifecycle(connection)
        _create_reliability_indexes(connection)
        return
    _migrate_v1(connection)
    _create_policy_events(connection)
    _create_policy_lifecycle(connection)
    _create_reliability_indexes(connection)


def _create_reliability_indexes(connection: sqlite3.Connection) -> None:
    """Keep bounded rolling-window span queries on the timestamp index."""
    connection.execute(
        "CREATE INDEX IF NOT EXISTS spans_started_idx ON spans(started_at DESC)"
    )


def _create_policy_events(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS policy_events (
            event_id TEXT PRIMARY KEY,
            run_id TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
            tool_name TEXT NOT NULL,
            decision TEXT NOT NULL CHECK(decision IN ('allow','deny','approval_required')),
            reason_code TEXT NOT NULL,
            policy_id TEXT,
            policy_version TEXT,
            request_digest TEXT,
            approval_requested INTEGER NOT NULL CHECK(approval_requested IN (0,1)),
            approval_supplied INTEGER NOT NULL CHECK(approval_supplied IN (0,1)),
            executed INTEGER CHECK(executed IN (0,1)),
            outcome TEXT NOT NULL CHECK(outcome IN ('blocked','awaiting_approval','pending','succeeded','failed','cancelled','policy_error')),
            error_type TEXT,
            created_at TEXT NOT NULL,
            completed_at TEXT
        )"""
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS policy_events_run_idx ON policy_events(run_id, created_at)"
    )


def _create_policy_lifecycle(connection: sqlite3.Connection) -> None:
    """Add immutable policy revisions, explicit activation, and sanitized eval summaries."""
    connection.execute(
        """CREATE TABLE IF NOT EXISTS policy_revisions (
            policy_id TEXT NOT NULL,
            version TEXT NOT NULL,
            content_digest TEXT NOT NULL,
            content_json TEXT NOT NULL,
            imported_at TEXT NOT NULL,
            previous_version TEXT,
            change_summary TEXT,
            validation_status TEXT NOT NULL CHECK(validation_status IN ('valid','invalid')),
            validation_message TEXT,
            PRIMARY KEY(policy_id, version)
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS active_policies (
            policy_id TEXT PRIMARY KEY,
            version TEXT NOT NULL,
            activated_at TEXT NOT NULL,
            FOREIGN KEY(policy_id, version) REFERENCES policy_revisions(policy_id, version)
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS policy_evaluations (
            evaluation_id TEXT PRIMARY KEY,
            policy_id TEXT NOT NULL,
            version TEXT NOT NULL,
            content_digest TEXT NOT NULL,
            evaluated_at TEXT NOT NULL,
            scenario_count INTEGER NOT NULL,
            passed_count INTEGER NOT NULL,
            report_json TEXT NOT NULL,
            FOREIGN KEY(policy_id, version) REFERENCES policy_revisions(policy_id, version)
        )"""
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS policy_revisions_imported_idx ON policy_revisions(policy_id, imported_at DESC)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS policy_evaluations_revision_idx ON policy_evaluations(policy_id, version, evaluated_at DESC)"
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS policy_revisions_no_update
           BEFORE UPDATE ON policy_revisions BEGIN
             SELECT RAISE(ABORT, 'policy revisions are immutable');
           END"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS policy_revisions_no_delete
           BEFORE DELETE ON policy_revisions BEGIN
             SELECT RAISE(ABORT, 'policy revisions are immutable');
           END"""
    )


def _create_schema(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE runs (
            run_id TEXT PRIMARY KEY,
            schema_version INTEGER NOT NULL,
            name TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            status TEXT NOT NULL CHECK(status IN ('running','ok','error','cancelled'))
        )"""
    )
    connection.execute(
        """CREATE TABLE spans (
            span_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
            parent_span_id TEXT REFERENCES spans(span_id),
            schema_version INTEGER NOT NULL,
            name TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            duration_ms REAL,
            status TEXT NOT NULL CHECK(status IN ('running','ok','error','cancelled')),
            input_json TEXT,
            output_json TEXT,
            error_type TEXT,
            error_message TEXT,
            attributes_json TEXT
        )"""
    )
    connection.execute("CREATE INDEX spans_run_parent_idx ON spans(run_id, parent_span_id)")
    connection.execute("CREATE INDEX runs_started_idx ON runs(started_at DESC)")


def _migrate_v1(connection: sqlite3.Connection) -> None:
    """Rebuild v1 tables to add typed attributes and the cancelled terminal state."""
    connection.execute("PRAGMA foreign_keys = OFF")
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DROP INDEX IF EXISTS spans_run_parent_idx")
        connection.execute("DROP INDEX IF EXISTS runs_started_idx")
        connection.execute("ALTER TABLE spans RENAME TO spans_v1")
        connection.execute("ALTER TABLE runs RENAME TO runs_v1")
        _create_schema(connection)
        connection.execute(
            """INSERT INTO runs(run_id,schema_version,name,started_at,ended_at,status)
               SELECT run_id,schema_version,name,started_at,ended_at,status FROM runs_v1"""
        )
        connection.execute(
            """INSERT INTO spans(span_id,run_id,parent_span_id,schema_version,name,started_at,
               ended_at,duration_ms,status,input_json,output_json,error_type,error_message,attributes_json)
               SELECT span_id,run_id,parent_span_id,schema_version,name,started_at,ended_at,
               duration_ms,status,input_json,output_json,error_type,error_message,NULL FROM spans_v1"""
        )
        connection.execute("DROP TABLE spans_v1")
        connection.execute("DROP TABLE runs_v1")
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.execute("PRAGMA foreign_keys = ON")


def encode(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)

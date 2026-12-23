"""Unit and concurrency tests for local SQLite storage."""

from __future__ import annotations

import gc
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import quote

from runflect import storage


class StorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_connect_creates_missing_nested_directories_and_schema(self) -> None:
        db_path = self.root / "nested" / "dir" / "runflect.sqlite3"
        self.assertFalse(db_path.parent.exists())

        with storage.connection(db_path) as db:
            tables = {
                row[0]
                for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            indexes = {
                row[0]
                for row in db.execute("SELECT name FROM sqlite_master WHERE type='index'")
            }
            triggers = {
                row[0]
                for row in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'")
            }
            fk_enabled = db.execute("PRAGMA foreign_keys").fetchone()[0]
            journal_mode = db.execute("PRAGMA journal_mode").fetchone()[0]

        self.assertTrue(db_path.is_file())
        self.assertEqual(fk_enabled, 1)
        # Document current default journal mode (rollback journal, not WAL).
        self.assertEqual(journal_mode.lower(), "delete")
        self.assertTrue(
            {
                "runs",
                "spans",
                "policy_events",
                "policy_revisions",
                "active_policies",
                "policy_evaluations",
            }.issubset(tables)
        )
        self.assertTrue(
            {
                "spans_run_parent_idx",
                "runs_started_idx",
                "spans_started_idx",
                "policy_events_run_idx",
                "policy_revisions_imported_idx",
                "policy_evaluations_revision_idx",
            }.issubset(indexes)
        )
        self.assertTrue(
            {"policy_revisions_no_update", "policy_revisions_no_delete"}.issubset(triggers)
        )

    def test_initial_state_is_empty_and_initialize_is_idempotent(self) -> None:
        db_path = self.root / "empty.sqlite3"
        # An empty pre-existing 0-byte file should initialize cleanly.
        db_path.write_bytes(b"")

        with storage.connection(db_path) as db:
            storage.initialize(db)
            storage.initialize(db)
            for table in (
                "runs",
                "spans",
                "policy_events",
                "policy_revisions",
                "active_policies",
                "policy_evaluations",
            ):
                count = db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                self.assertEqual(count, 0)

    def test_corrupted_sqlite_file_raises_database_error(self) -> None:
        db_path = self.root / "corrupt.sqlite3"
        db_path.write_bytes(b"not a valid sqlite database header" * 16)

        with self.assertRaises(sqlite3.DatabaseError):
            storage.connect(db_path)
        # storage.connect() currently leaks the open sqlite3.Connection on
        # initialize() failure; collect so Windows releases the file handle.
        gc.collect()

    def test_connection_context_rolls_back_on_error_and_closes(self) -> None:
        db_path = self.root / "rollback.sqlite3"
        with self.assertRaisesRegex(RuntimeError, "boom"):
            with storage.connection(db_path) as db:
                db.execute(
                    "INSERT INTO runs(run_id,schema_version,name,started_at,status) VALUES (?,?,?,?,?)",
                    ("r-rollback", storage.SCHEMA_VERSION, "will-rollback", "2026-01-01T00:00:00+00:00", "running"),
                )
                raise RuntimeError("boom")

        with storage.connection(db_path) as db:
            row = db.execute("SELECT * FROM runs WHERE run_id='r-rollback'").fetchone()
            self.assertIsNone(row)

    def test_check_constraints_foreign_keys_and_immutability_triggers(self) -> None:
        db_path = self.root / "constraints.sqlite3"
        with storage.connection(db_path) as db:
            # Invalid run status
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(
                    "INSERT INTO runs(run_id,schema_version,name,started_at,status) VALUES (?,?,?,?,?)",
                    ("r-bad", storage.SCHEMA_VERSION, "bad", "2026-01-01T00:00:00+00:00", "unknown"),
                )

            # Orphan span rejected by FK
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(
                    "INSERT INTO spans(span_id,run_id,schema_version,name,started_at,status) VALUES (?,?,?,?,?,?)",
                    ("s-orphan", "missing-run", storage.SCHEMA_VERSION, "span", "2026-01-01T00:00:00+00:00", "ok"),
                )

            # Valid run, span, and linked policy event
            db.execute(
                "INSERT INTO runs(run_id,schema_version,name,started_at,status) VALUES (?,?,?,?,?)",
                ("r-1", storage.SCHEMA_VERSION, "valid", "2026-01-01T00:00:00+00:00", "ok"),
            )
            db.execute(
                "INSERT INTO spans(span_id,run_id,schema_version,name,started_at,status) VALUES (?,?,?,?,?,?)",
                ("s-1", "r-1", storage.SCHEMA_VERSION, "root", "2026-01-01T00:00:00+00:00", "ok"),
            )
            # Invalid policy event decision
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(
                    """INSERT INTO policy_events(
                        event_id,run_id,tool_name,decision,reason_code,
                        approval_requested,approval_supplied,outcome,created_at
                    ) VALUES (?,?,?,?,?,?,?,?,?)""",
                    ("e-bad", "r-1", "lookup", "maybe", "r", 0, 0, "blocked", "2026-01-01T00:00:00+00:00"),
                )
            db.execute(
                """INSERT INTO policy_events(
                    event_id,run_id,tool_name,decision,reason_code,
                    approval_requested,approval_supplied,outcome,created_at
                ) VALUES (?,?,?,?,?,?,?,?,?)""",
                ("e-1", "r-1", "lookup", "allow", "allowed", 0, 0, "succeeded", "2026-01-01T00:00:00+00:00"),
            )

            # Deleting run cascades spans and sets policy_events.run_id to NULL
            db.execute("DELETE FROM runs WHERE run_id='r-1'")
            self.assertIsNone(db.execute("SELECT 1 FROM spans WHERE span_id='s-1'").fetchone())
            event_row = db.execute("SELECT run_id FROM policy_events WHERE event_id='e-1'").fetchone()
            self.assertIsNotNone(event_row)
            self.assertIsNone(event_row[0])

            # Immutability triggers block UPDATE and DELETE on policy_revisions
            db.execute(
                """INSERT INTO policy_revisions(
                    policy_id,version,content_digest,content_json,imported_at,validation_status
                ) VALUES (?,?,?,?,?,?)""",
                ("p-1", "1.0", "d" * 64, "{}", "2026-01-01T00:00:00+00:00", "valid"),
            )
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                db.execute("UPDATE policy_revisions SET content_json='{\"x\":1}' WHERE policy_id='p-1'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                db.execute("DELETE FROM policy_revisions WHERE policy_id='p-1'")

            # active_policies FK rejects missing revision
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(
                    "INSERT INTO active_policies(policy_id,version,activated_at) VALUES (?,?,?)",
                    ("p-1", "9.9", "2026-01-01T00:00:00+00:00"),
                )

    def test_v1_schema_migration_preserves_data_and_supports_cancelled(self) -> None:
        db_path = self.root / "v1.sqlite3"
        raw = sqlite3.connect(db_path)
        try:
            raw.execute(
                """CREATE TABLE runs (
                    run_id TEXT PRIMARY KEY,
                    schema_version INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    status TEXT NOT NULL CHECK(status IN ('running','ok','error'))
                )"""
            )
            raw.execute(
                """CREATE TABLE spans (
                    span_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
                    parent_span_id TEXT REFERENCES spans(span_id),
                    schema_version INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    duration_ms REAL,
                    status TEXT NOT NULL CHECK(status IN ('running','ok','error')),
                    input_json TEXT,
                    output_json TEXT,
                    error_type TEXT,
                    error_message TEXT
                )"""
            )
            raw.execute(
                "INSERT INTO runs VALUES ('r-v1', 1, 'legacy-run', '2025-01-01T00:00:00+00:00', '2025-01-01T00:00:01+00:00', 'ok')"
            )
            raw.execute(
                "INSERT INTO spans VALUES ('s-v1', 'r-v1', NULL, 1, 'legacy-span', '2025-01-01T00:00:00+00:00', '2025-01-01T00:00:01+00:00', 1000.0, 'ok', '{\"q\":1}', '{\"a\":2}', NULL, NULL)"
            )
            raw.commit()
        finally:
            raw.close()

        with storage.connection(db_path) as db:
            run_row = db.execute("SELECT name, status FROM runs WHERE run_id='r-v1'").fetchone()
            self.assertEqual(tuple(run_row), ("legacy-run", "ok"))
            span_row = db.execute(
                "SELECT name, attributes_json, input_json FROM spans WHERE span_id='s-v1'"
            ).fetchone()
            self.assertEqual(span_row[0], "legacy-span")
            self.assertIsNone(span_row[1])
            self.assertEqual(json.loads(span_row[2]), {"q": 1})

            # Migrated schema accepts cancelled status
            db.execute(
                "INSERT INTO runs(run_id,schema_version,name,started_at,status) VALUES (?,?,?,?,?)",
                ("r-cancel", storage.SCHEMA_VERSION, "cancelled-run", "2026-01-01T00:00:00+00:00", "cancelled"),
            )

    def test_encode_handles_unicode_non_json_types_and_boundaries(self) -> None:
        encoded = storage.encode({"path": Path("/tmp/demo"), "msg": "café", "empty": [], "none": None})
        self.assertIn("café", encoded)
        self.assertNotIn(": ", encoded)
        parsed = json.loads(encoded)
        self.assertEqual(parsed["empty"], [])
        self.assertIsNone(parsed["none"])
        self.assertTrue(parsed["path"].endswith("demo"))

        # Malformed stored JSON is simply text at the storage layer; decode errors surface cleanly.
        with self.assertRaises(json.JSONDecodeError):
            json.loads("{corrupted-json")

    def test_concurrent_initialization_and_read_write_safety(self) -> None:
        db_path = self.root / "concurrent.sqlite3"
        writer_count = 4
        writes_per_thread = 15
        reader_count = 3
        barrier = threading.Barrier(writer_count + reader_count)
        errors: list[BaseException] = []
        errors_lock = threading.Lock()
        done = threading.Event()
        read_observations: list[int] = []

        def record_error(exc: BaseException) -> None:
            with errors_lock:
                errors.append(exc)

        def writer(worker_id: int) -> None:
            try:
                barrier.wait(timeout=10)
                for idx in range(writes_per_thread):
                    run_id = f"run-{worker_id}-{idx}"
                    span_id = f"span-{worker_id}-{idx}"
                    with storage.connection(db_path) as db:
                        db.execute(
                            "INSERT INTO runs(run_id,schema_version,name,started_at,status) VALUES (?,?,?,?,?)",
                            (run_id, storage.SCHEMA_VERSION, f"w{worker_id}-{idx}", "2026-01-01T00:00:00+00:00", "ok"),
                        )
                        db.execute(
                            "INSERT INTO spans(span_id,run_id,schema_version,name,started_at,status,attributes_json) VALUES (?,?,?,?,?,?,?)",
                            (span_id, run_id, storage.SCHEMA_VERSION, "op", "2026-01-01T00:00:00+00:00", "ok", storage.encode({"worker": worker_id})),
                        )
            except BaseException as exc:
                record_error(exc)

        def readonly_reader() -> None:
            try:
                barrier.wait(timeout=10)
                uri = f"file:{quote(db_path.resolve().as_posix(), safe='/:' )}?mode=ro"
                while not done.is_set():
                    if not db_path.exists():
                        continue
                    try:
                        ro = sqlite3.connect(uri, uri=True, timeout=5)
                        try:
                            ro.execute("PRAGMA query_only = ON")
                            ro.execute("PRAGMA busy_timeout = 5000")
                            count = ro.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
                            read_observations.append(count)
                        except sqlite3.OperationalError as exc:
                            # Table may not exist yet on the very first instant while writer initializes.
                            if "no such table" not in str(exc).lower():
                                raise
                        finally:
                            ro.close()
                    except sqlite3.OperationalError as exc:
                        if "unable to open database file" not in str(exc).lower():
                            raise
            except BaseException as exc:
                record_error(exc)

        readers = [threading.Thread(target=readonly_reader) for _ in range(reader_count)]
        writers = [threading.Thread(target=writer, args=(i,)) for i in range(writer_count)]
        for thread in readers + writers:
            thread.start()
        for thread in writers:
            thread.join(timeout=30)
        done.set()
        for thread in readers:
            thread.join(timeout=10)

        self.assertEqual(errors, [], f"Concurrent storage errors: {errors!r}")
        with storage.connection(db_path) as db:
            total_runs = db.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            total_spans = db.execute("SELECT COUNT(*) FROM spans").fetchone()[0]
        self.assertEqual(total_runs, writer_count * writes_per_thread)
        self.assertEqual(total_spans, writer_count * writes_per_thread)
        self.assertGreater(len(read_observations), 0)


if __name__ == "__main__":
    unittest.main()

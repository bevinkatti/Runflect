import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runflect import run
from runflect.recorder import MAX_CAPTURED_PAYLOAD_BYTES, MAX_ERROR_MESSAGE_CHARS


class RecorderTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db = Path(self.tempdir.name) / "traces.sqlite3"

    def tearDown(self):
        self.tempdir.cleanup()

    def rows(self):
        connection = sqlite3.connect(self.db)
        try:
            connection.row_factory = sqlite3.Row
            return connection.execute("SELECT * FROM spans ORDER BY started_at, span_id").fetchall()
        finally:
            connection.close()

    def test_nested_spans_persist_relationships_and_redact(self):
        with run("test-run", self.db) as execution:
            with execution.span("parent", input={"api_key": "do-not-store", "query": "hello"}) as parent:
                parent.set_output({"access_token": "private", "ok": True})
                with execution.span("child") as child:
                    child.set_output({"answer": "world"})
        rows = self.rows()
        self.assertEqual(len(rows), 2)
        by_name = {row["name"]: row for row in rows}
        self.assertEqual(by_name["parent"]["status"], "ok")
        self.assertIsNone(by_name["parent"]["parent_span_id"])
        self.assertEqual(by_name["child"]["parent_span_id"], by_name["parent"]["span_id"])
        self.assertEqual(json.loads(by_name["parent"]["input_json"])["api_key"], "[REDACTED]")
        self.assertEqual(json.loads(by_name["parent"]["output_json"])["access_token"], "[REDACTED]")
        connection = sqlite3.connect(self.db)
        try:
            self.assertEqual(connection.execute("SELECT status FROM runs").fetchone()[0], "ok")
        finally:
            connection.close()

    def test_exceptions_are_recorded_and_propagated(self):
        with self.assertRaisesRegex(ValueError, "bad tool"):
            with run("failed-run", self.db, capture_error_messages=True) as execution:
                with execution.span("tool"):
                    raise ValueError("bad tool")
        row = self.rows()[0]
        self.assertEqual(row["status"], "error")
        self.assertEqual(row["error_type"], "ValueError")
        self.assertEqual(row["error_message"], "bad tool")
        connection = sqlite3.connect(self.db)
        try:
            self.assertEqual(connection.execute("SELECT status FROM runs").fetchone()[0], "error")
        finally:
            connection.close()

    def test_error_messages_are_omitted_by_default(self):
        marker = "api_key=embedded-secret-marker"
        with self.assertRaisesRegex(ValueError, "embedded-secret-marker"):
            with run("private-error", self.db) as execution:
                with execution.span("tool"):
                    raise ValueError(marker)
        row = self.rows()[0]
        self.assertEqual(row["error_type"], "ValueError")
        self.assertIsNone(row["error_message"])

    def test_payload_capture_has_a_byte_limit_and_safe_omission_metadata(self):
        large = "x" * MAX_CAPTURED_PAYLOAD_BYTES
        with run("bounded-payload", self.db) as execution:
            with execution.span(
                "bounded",
                input={"nested": {"password": "input-secret"}, "oversized": large},
            ) as span:
                span.set_output({"oversized": large, "token": "output-secret"})
        row = self.rows()[0]
        attributes = json.loads(row["attributes_json"])
        self.assertIsNone(row["input_json"])
        self.assertIsNone(row["output_json"])
        self.assertEqual(attributes["runflect.capture.input"], "omitted_size_limit")
        self.assertEqual(attributes["runflect.capture.output"], "omitted_size_limit")
        serialized = json.dumps(dict(row))
        self.assertNotIn("input-secret", serialized)
        self.assertNotIn("output-secret", serialized)

    def test_recursive_payload_is_omitted_without_breaking_trace_capture(self):
        recursive = []
        recursive.append(recursive)
        with run("recursive-payload", self.db) as execution:
            with execution.span("safe-metadata", input=recursive, attributes={"operation.type": "tool"}):
                pass
        row = self.rows()[0]
        attributes = json.loads(row["attributes_json"])
        self.assertIsNone(row["input_json"])
        self.assertEqual(attributes["runflect.capture.input"], "omitted_unserializable")
        self.assertEqual(attributes["operation.type"], "tool")

    def test_non_json_payload_is_omitted_without_stringifying_arbitrary_objects(self):
        class SensitiveObject:
            def __str__(self):
                raise AssertionError("payload object must not be stringified")

        with run("non-json-payload", self.db) as execution:
            with execution.span("safe-metadata", input=SensitiveObject()):
                pass
        row = self.rows()[0]
        attributes = json.loads(row["attributes_json"])
        self.assertIsNone(row["input_json"])
        self.assertEqual(attributes["runflect.capture.input"], "omitted_unserializable")

    def test_explicit_error_message_capture_is_bounded(self):
        message = "x" * (MAX_ERROR_MESSAGE_CHARS + 1)
        with self.assertRaisesRegex(ValueError, "x+"):
            with run("bounded-error", self.db, capture_error_messages=True) as execution:
                with execution.span("tool"):
                    raise ValueError(message)
        self.assertIsNone(self.rows()[0]["error_message"])

    def test_trace_finish_failure_does_not_repeat_tool_side_effect(self):
        calls = []
        with patch("runflect.recorder.Span.finish", side_effect=sqlite3.OperationalError("database is locked")) as finish:
            with self.assertRaises(sqlite3.OperationalError):
                with run("trace-failure", self.db) as execution:
                    with execution.span("tool"):
                        calls.append("performed")
        self.assertEqual(calls, ["performed"])
        self.assertEqual(finish.call_count, 1)

    def test_concurrent_async_children_keep_their_parent(self):
        async def exercise():
            with run("concurrent-run", self.db) as execution:
                with execution.span("parent") as parent:
                    async def child(name):
                        with execution.span(name):
                            await asyncio.sleep(0.005)

                    await asyncio.gather(child("left"), child("right"))
                    return parent.span_id

        parent_id = asyncio.run(exercise())
        rows = {row["name"]: row for row in self.rows()}
        self.assertEqual(rows["parent"]["span_id"], parent_id)
        self.assertEqual(rows["left"]["parent_span_id"], parent_id)
        self.assertEqual(rows["right"]["parent_span_id"], parent_id)

    def test_typed_attributes_are_bounded_and_allowlisted(self):
        with run("attribute-run", self.db) as execution:
            with execution.span(
                "attribute-span",
                input={"note": "ordinary string contains api_key=visible-marker"},
                attributes={
                    "operation.type": "tool",
                    "tool.name": "local",
                    "component.id": "file:../unsafe",
                    "raw.prompt": "must not persist",
                    "tool.call_id": ["malformed"],
                    "framework.version": "x" * 257,
                    "model.name": "sk-1234567890abcdefghijkl",
                    "model.provider": "api_key=ATTRIBUTE-SECRET",
                },
            ) as span:
                span.set_attributes({"tool.call_id": "call-1"})
        row = self.rows()[0]
        attributes = json.loads(row["attributes_json"])
        self.assertEqual(attributes["operation.type"], "tool")
        self.assertEqual(attributes["tool.call_id"], "call-1")
        self.assertNotIn("raw.prompt", attributes)
        self.assertNotIn("component.id", attributes)
        self.assertNotIn("framework.version", attributes)
        self.assertNotIn("model.name", attributes)
        self.assertNotIn("model.provider", attributes)
        self.assertIn("visible-marker", row["input_json"])

    def test_explicit_component_attribution_is_optional_and_validated(self):
        with run("attributed", self.db) as execution:
            with execution.span("source-operation", component_id="file:src/agent.py"):
                pass
            with execution.span("unattributed-operation"):
                pass
        rows = {row["name"]: row for row in self.rows()}
        self.assertEqual(json.loads(rows["source-operation"]["attributes_json"])["component.id"], "file:src/agent.py")
        self.assertNotIn("component.id", json.loads(rows["unattributed-operation"]["attributes_json"]))
        with run("invalid-attribution", self.db) as execution:
            with self.assertRaises(ValueError):
                execution.span("invalid", component_id="../unsafe")
            with self.assertRaises(ValueError):
                execution.span("credential", component_id="pkg:pypi/api_key=secret")
            with self.assertRaises(ValueError):
                execution.span("credential-path", component_id="file:src/private-key.txt")

    def test_v1_database_migrates_and_preserves_existing_trace(self):
        connection = sqlite3.connect(self.db)
        try:
            connection.executescript(
                """
                CREATE TABLE runs (
                  run_id TEXT PRIMARY KEY, schema_version INTEGER NOT NULL, name TEXT NOT NULL,
                  started_at TEXT NOT NULL, ended_at TEXT,
                  status TEXT NOT NULL CHECK(status IN ('running','ok','error'))
                );
                CREATE TABLE spans (
                  span_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
                  parent_span_id TEXT REFERENCES spans(span_id), schema_version INTEGER NOT NULL,
                  name TEXT NOT NULL, started_at TEXT NOT NULL, ended_at TEXT, duration_ms REAL,
                  status TEXT NOT NULL CHECK(status IN ('running','ok','error')),
                  input_json TEXT, output_json TEXT, error_type TEXT, error_message TEXT
                );
                CREATE INDEX spans_run_parent_idx ON spans(run_id, parent_span_id);
                CREATE INDEX runs_started_idx ON runs(started_at DESC);
                INSERT INTO runs VALUES('old-run',1,'old','2026-01-01',NULL,'ok');
                INSERT INTO spans VALUES('old-span','old-run',NULL,1,'old-span','2026-01-01',NULL,NULL,'ok',NULL,NULL,NULL,NULL);
                """
            )
            connection.commit()
        finally:
            connection.close()
        with run("new-run", self.db) as execution:
            with execution.span("new-span"):
                pass
        connection = sqlite3.connect(self.db)
        try:
            connection.row_factory = sqlite3.Row
            old = connection.execute("SELECT * FROM spans WHERE span_id='old-span'").fetchone()
            new = connection.execute("SELECT * FROM spans WHERE name='new-span'").fetchone()
            self.assertEqual(old["schema_version"], 1)
            self.assertIsNone(old["attributes_json"])
            self.assertEqual(new["schema_version"], 4)
            self.assertIsNotNone(new["attributes_json"])
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
        finally:
            connection.close()

    def test_v2_database_adds_policy_events_without_losing_traces(self):
        connection = sqlite3.connect(self.db)
        try:
            connection.executescript(
                """
                CREATE TABLE runs (
                  run_id TEXT PRIMARY KEY, schema_version INTEGER NOT NULL, name TEXT NOT NULL,
                  started_at TEXT NOT NULL, ended_at TEXT,
                  status TEXT NOT NULL CHECK(status IN ('running','ok','error','cancelled'))
                );
                CREATE TABLE spans (
                  span_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
                  parent_span_id TEXT REFERENCES spans(span_id), schema_version INTEGER NOT NULL,
                  name TEXT NOT NULL, started_at TEXT NOT NULL, ended_at TEXT, duration_ms REAL,
                  status TEXT NOT NULL CHECK(status IN ('running','ok','error','cancelled')),
                  input_json TEXT, output_json TEXT, error_type TEXT, error_message TEXT, attributes_json TEXT
                );
                CREATE INDEX spans_run_parent_idx ON spans(run_id, parent_span_id);
                CREATE INDEX runs_started_idx ON runs(started_at DESC);
                INSERT INTO runs VALUES('v2-run',2,'preserve-me','2026-01-01',NULL,'ok');
                INSERT INTO spans VALUES('v2-span','v2-run',NULL,2,'preserve-span','2026-01-01',NULL,NULL,'ok',NULL,NULL,NULL,NULL,'{"operation.type":"node"}');
                """
            )
            connection.commit()
        finally:
            connection.close()
        with run("new-run", self.db) as execution:
            with execution.span("new-span"):
                pass
        connection = sqlite3.connect(self.db)
        try:
            connection.row_factory = sqlite3.Row
            old = connection.execute("SELECT * FROM spans WHERE span_id='v2-span'").fetchone()
            event_table = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='policy_events'"
            ).fetchone()
            self.assertEqual(old["schema_version"], 2)
            self.assertEqual(json.loads(old["attributes_json"])["operation.type"], "node")
            self.assertIsNotNone(event_table)
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()

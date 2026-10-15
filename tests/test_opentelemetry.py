import asyncio
import builtins
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult
from opentelemetry.trace import StatusCode

from runflect import run
from runflect.integrations.opentelemetry import (
    OpenTelemetryDependencyError,
    TraceExportError,
    export_trace,
)


class MemoryExporter(SpanExporter):
    def __init__(self, *, result=SpanExportResult.SUCCESS, error=None, partial=False):
        self.result = result
        self.error = error
        self.partial = partial
        self.spans = []
        self.calls = 0

    def export(self, spans):
        self.calls += 1
        if self.error is not None:
            raise self.error
        selected = list(spans)
        self.spans.extend(selected[:1] if self.partial else selected)
        return self.result

    def shutdown(self):
        pass

    def force_flush(self, timeout_millis=30000):
        return True


class OpenTelemetryExportTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db = Path(self.tempdir.name) / "trace.sqlite3"

    def tearDown(self):
        self.tempdir.cleanup()

    def test_exports_one_span_with_trace_identity_time_status_and_safe_attributes(self):
        with run("simple", self.db) as execution:
            with execution.span("lookup", attributes={
                "operation.type": "tool", "tool.name": "lookup", "unapproved.secret": "hidden"
            }):
                pass
        exporter = MemoryExporter()
        result = export_trace(execution.run_id, exporter, db_path=self.db)
        self.assertEqual(result.span_count, 1)
        self.assertEqual(exporter.calls, 1)
        span = exporter.spans[0]
        self.assertEqual(span.name, "lookup")
        self.assertEqual(span.context.trace_id, int(execution.run_id.replace("-", ""), 16))
        self.assertEqual(span.status.status_code, StatusCode.OK)
        # Recorder timestamps are stored at millisecond precision, so a very short
        # span can legitimately map to a zero-duration OpenTelemetry span.
        self.assertGreaterEqual(span.end_time, span.start_time)
        self.assertEqual(span.attributes["operation.type"], "tool")
        self.assertNotIn("unapproved.secret", span.attributes)
        self.assertNotIn("api_key", span.attributes)

    def test_nested_spans_keep_parent_and_trace_relationships(self):
        with run("nested", self.db) as execution:
            with execution.span("root") as parent:
                with execution.span("child"):
                    pass
        exporter = MemoryExporter()
        export_trace(execution.run_id, exporter, db_path=self.db)
        by_name = {span.name: span for span in exporter.spans}
        self.assertEqual(by_name["root"].context.trace_id, by_name["child"].context.trace_id)
        self.assertEqual(by_name["child"].parent.span_id, by_name["root"].context.span_id)
        self.assertEqual(by_name["child"].parent.trace_id, by_name["root"].context.trace_id)

    def test_failed_and_cancelled_spans_map_without_exporting_error_messages(self):
        with run("failed", self.db) as execution:
            try:
                with execution.span("failed-tool"):
                    raise ValueError("password=secret-error-value")
            except ValueError:
                pass
        exporter = MemoryExporter()
        export_trace(execution.run_id, exporter, db_path=self.db)
        span = exporter.spans[0]
        self.assertEqual(span.status.status_code, StatusCode.ERROR)
        self.assertEqual(span.status.description, "ValueError")
        self.assertNotIn("secret-error-value", repr(span))

        cancelled_db = Path(self.tempdir.name) / "cancelled.sqlite3"
        with run("cancelled", cancelled_db) as cancelled_run:
            try:
                with cancelled_run.span("cancelled-tool"):
                    raise asyncio.CancelledError()
            except asyncio.CancelledError:
                pass
        cancelled_exporter = MemoryExporter()
        export_trace(cancelled_run.run_id, cancelled_exporter, db_path=cancelled_db)
        cancelled = cancelled_exporter.spans[0]
        self.assertEqual(cancelled.status.status_code, StatusCode.UNSET)
        self.assertEqual(cancelled.attributes["runflect.status"], "cancelled")
        self.assertEqual(cancelled.attributes["error.type"], "CancelledError")

    def test_sensitive_payloads_and_unsafe_optional_attributes_are_excluded(self):
        with run("private", self.db) as execution:
            with execution.span(
                "safe-operation",
                input={"nested": {"password": "INPUT-SECRET"}, "text": "api_key=INPUT-TEXT"},
                attributes={"operation.type": "tool", "tool.name": "safe-operation"},
            ) as span:
                span.set_output({"access_token": "OUTPUT-SECRET", "text": "OUTPUT-TEXT"})
        db = sqlite3.connect(self.db)
        try:
            db.execute(
                "UPDATE spans SET attributes_json=? WHERE span_id=?",
                (json.dumps({
                    "operation.type": "tool",
                    "tool.name": "api_key=ATTRIBUTE-SECRET",
                    "extra": "credential=UNKNOWN-SECRET",
                    "runflect.capture.input": "captured",
                    "runflect.capture.output": "captured",
                }), span.span_id),
            )
            db.commit()
        finally:
            db.close()
        exporter = MemoryExporter()
        result = export_trace(execution.run_id, exporter, db_path=self.db)
        serialized = repr(exporter.spans)
        for secret in (
            "INPUT-SECRET", "INPUT-TEXT", "OUTPUT-SECRET", "OUTPUT-TEXT",
            "ATTRIBUTE-SECRET", "UNKNOWN-SECRET",
        ):
            self.assertNotIn(secret, serialized)
        self.assertEqual(exporter.spans[0].attributes["operation.type"], "tool")
        self.assertEqual(exporter.spans[0].attributes["runflect.capture.input"], "captured")
        self.assertEqual(exporter.spans[0].attributes["runflect.capture.output"], "captured")
        self.assertGreaterEqual(result.dropped_metadata_count, 2)

    def test_malformed_optional_metadata_is_omitted_but_trace_exports(self):
        with run("bad-metadata", self.db) as execution:
            with execution.span("simple"):
                pass
        db = sqlite3.connect(self.db)
        try:
            db.execute("UPDATE spans SET attributes_json='not-json' WHERE run_id=?", (execution.run_id,))
            db.commit()
        finally:
            db.close()
        exporter = MemoryExporter()
        result = export_trace(execution.run_id, exporter, db_path=self.db)
        self.assertEqual(result.span_count, 1)
        self.assertEqual(result.dropped_metadata_count, 1)
        self.assertNotIn("error.message", exporter.spans[0].attributes)

    def test_missing_dependency_has_install_guidance(self):
        with patch(
            "builtins.__import__",
            side_effect=lambda name, *args, **kwargs: (
                (_ for _ in ()).throw(ImportError("blocked for test"))
                if name.startswith("opentelemetry")
                else original_import(name, *args, **kwargs)
            ),
        ):
            original_import = builtins.__import__
            with self.assertRaisesRegex(OpenTelemetryDependencyError, r"install the opentelemetry extra"):
                export_trace("00000000-0000-0000-0000-000000000001", MemoryExporter(), db_path=self.db)

    def test_core_recording_imports_without_open_telemetry(self):
        script = """import builtins, sys
original = builtins.__import__
def blocked(name, *args, **kwargs):
    if name.startswith('opentelemetry'):
        raise ImportError('blocked optional dependency')
    return original(name, *args, **kwargs)
builtins.__import__ = blocked
import runflect
from runflect.integrations.opentelemetry import export_trace
with runflect.run('dependency-free', sys.argv[1]) as execution:
    with execution.span('plain'):
        pass
assert execution.run_id
"""
        completed = subprocess.run(
            [sys.executable, "-c", script, str(self.db)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_missing_optional_metadata_is_safe_and_exportable(self):
        with run("missing-metadata", self.db) as execution:
            with execution.span("plain-span"):
                pass
        exporter = MemoryExporter()
        result = export_trace(execution.run_id, exporter, db_path=self.db)
        self.assertEqual(result.span_count, 1)
        self.assertEqual(result.dropped_metadata_count, 0)
        self.assertEqual(exporter.spans[0].attributes["runflect.status"], "ok")

    def test_exporter_failure_is_sanitized_and_not_marked_exported(self):
        with run("failure", self.db) as execution:
            with execution.span("safe"):
                pass
        exporter = MemoryExporter(error=RuntimeError("credential=DO-NOT-LEAK"))
        with self.assertRaises(TraceExportError) as caught:
            export_trace(execution.run_id, exporter, db_path=self.db)
        self.assertNotIn("DO-NOT-LEAK", str(caught.exception))
        exporter.error = None
        exporter.result = SpanExportResult.SUCCESS
        result = export_trace(execution.run_id, exporter, db_path=self.db)
        self.assertFalse(result.already_exported)
        self.assertEqual(exporter.calls, 2)

    def test_partial_failure_is_not_marked_successful_and_retry_is_explicit(self):
        with run("partial", self.db) as execution:
            with execution.span("parent"):
                with execution.span("child"):
                    pass
        exporter = MemoryExporter(result=SpanExportResult.FAILURE, partial=True)
        with self.assertRaises(TraceExportError):
            export_trace(execution.run_id, exporter, db_path=self.db)
        self.assertEqual(len(exporter.spans), 1)
        exporter.partial = False
        exporter.result = SpanExportResult.SUCCESS
        retried = export_trace(execution.run_id, exporter, db_path=self.db)
        self.assertEqual(retried.span_count, 2)
        self.assertEqual(len(exporter.spans), 3)  # The sink may already have received the partial batch.

    def test_repeated_successful_export_is_deduplicated_per_exporter(self):
        with run("repeat", self.db) as execution:
            with execution.span("one"):
                pass
        exporter = MemoryExporter()
        first = export_trace(execution.run_id, exporter, db_path=self.db)
        second = export_trace(execution.run_id, exporter, db_path=self.db)
        self.assertEqual(first.span_count, 1)
        self.assertTrue(second.already_exported)
        self.assertEqual(second.span_count, 0)
        self.assertEqual(exporter.calls, 1)

    def test_incomplete_trace_is_rejected_without_export(self):
        with run("incomplete", self.db) as execution:
            with execution.span("done"):
                pass
        db = sqlite3.connect(self.db)
        try:
            db.execute("UPDATE runs SET status='running',ended_at=NULL WHERE run_id=?", (execution.run_id,))
            db.commit()
        finally:
            db.close()
        exporter = MemoryExporter()
        with self.assertRaisesRegex(TraceExportError, "incomplete"):
            export_trace(execution.run_id, exporter, db_path=self.db)
        self.assertEqual(exporter.calls, 0)


if __name__ == "__main__":
    unittest.main()

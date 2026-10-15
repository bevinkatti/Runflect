"""Explicit export of recorded Runflect traces through OpenTelemetry exporters.

OpenTelemetry packages are imported lazily so the core recorder remains dependency-free.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import threading
import uuid
import weakref
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..recorder import _validated_attributes, default_db_path

_UNSAFE_TEXT = re.compile(
    r"(?i)(?:\bbearer\s+\S+|\b(?:api[_-]?key|password|passwd|secret|token|credential)"
    r"\s*[:=]\s*\S+|\bsk-[a-z0-9_-]{12,}\b|\bgh[pousr]_[a-z0-9]{12,}\b)"
)
_ERROR_TYPE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,127}$")
_CAPTURE_STATES = {"captured", "omitted_size_limit", "omitted_unserializable"}


class OpenTelemetryDependencyError(ImportError):
    """Raised when export is requested without the optional OpenTelemetry extra."""


class TraceExportError(RuntimeError):
    """A recorded trace could not be safely or completely exported."""


@dataclass(frozen=True)
class TraceExportResult:
    run_id: str
    span_count: int
    already_exported: bool = False
    dropped_metadata_count: int = 0
    orphaned_parent_count: int = 0


_EXPORT_LOCK = threading.RLock()
# Key by exporter identity and trace database/run. Weak references avoid retaining normal
# exporter instances for the lifetime of the process.
_EXPORTED: dict[int, tuple[Any, set[tuple[str, str]]]] = {}


def _exporter_for(entry: tuple[Any, set[tuple[str, str]]]) -> Any:
    reference = entry[0]
    return reference() if isinstance(reference, weakref.ReferenceType) else reference


def _forget_exporter(reference: weakref.ReferenceType, key: int) -> None:
    with _EXPORT_LOCK:
        entry = _EXPORTED.get(key)
        if entry is not None and entry[0] is reference:
            _EXPORTED.pop(key, None)


def _load_otel():
    try:
        from opentelemetry.context import Context
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import IdGenerator, SpanProcessor, TracerProvider
        from opentelemetry.sdk.trace.export import SpanExportResult
        from opentelemetry.trace import (
            NonRecordingSpan,
            SpanKind,
            Status,
            StatusCode,
            set_span_in_context,
        )
    except ImportError:
        raise OpenTelemetryDependencyError(
            "OpenTelemetry export requires the optional 'opentelemetry' extra; "
            "install the opentelemetry extra (from a checkout: python -m pip install -e '.[opentelemetry]')"
        ) from None
    return {
        "Context": Context,
        "Resource": Resource,
        "IdGenerator": IdGenerator,
        "SpanProcessor": SpanProcessor,
        "TracerProvider": TracerProvider,
        "SpanExportResult": SpanExportResult,
        "NonRecordingSpan": NonRecordingSpan,
        "SpanKind": SpanKind,
        "Status": Status,
        "StatusCode": StatusCode,
        "set_span_in_context": set_span_in_context,
    }


def _time_ns(value: Any) -> int:
    if not isinstance(value, str):
        raise TraceExportError("trace contains an invalid timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
        return int(parsed.astimezone(timezone.utc).timestamp() * 1_000_000_000)
    except (ValueError, OverflowError):
        raise TraceExportError("trace contains an invalid timestamp") from None


def _span_id(value: str) -> int:
    try:
        raw = uuid.UUID(value).bytes
    except (ValueError, TypeError, AttributeError):
        raise TraceExportError("trace contains an invalid span identifier") from None
    result = int.from_bytes(hashlib.sha256(raw).digest()[:8], "big")
    return result or 1


def _safe_text(value: Any, *, fallback: str) -> tuple[str, bool]:
    if not isinstance(value, str) or not value or len(value) > 256 or _UNSAFE_TEXT.search(value):
        return fallback, False
    return value, True


def _safe_attributes(raw: Any) -> tuple[dict[str, Any], int]:
    if raw is None:
        return {}, 0
    if not isinstance(raw, str):
        return {}, 1
    try:
        decoded = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {}, 1
    if not isinstance(decoded, dict):
        return {}, 1
    try:
        approved = _validated_attributes(decoded)
    except (TypeError, ValueError):
        return {}, 1
    safe: dict[str, Any] = {}
    dropped = 0
    for key, value in approved.items():
        if key.startswith("runflect.capture.") and value not in _CAPTURE_STATES:
            dropped += 1
            continue
        if isinstance(value, str) and _UNSAFE_TEXT.search(value):
            dropped += 1
            continue
        safe[key] = value
    dropped += len(decoded) - len(approved)
    return safe, dropped


def _id_generator(generator_base: type, trace_id: int, span_ids: list[int]):
    """Create an SDK IdGenerator without importing the optional SDK at module load."""

    class RunflectIdGenerator(generator_base):
        def __init__(self):
            super().__init__()
            self._trace_id = trace_id
            self._span_ids = iter(span_ids)

        def generate_trace_id(self) -> int:
            return self._trace_id

        def is_trace_id_random(self) -> bool:
            # Run IDs are UUIDv4 values, so their bits already meet the SDK's randomness flag.
            return True

        def generate_span_id(self) -> int:
            try:
                return next(self._span_ids)
            except StopIteration:
                raise TraceExportError("trace span identifiers could not be mapped") from None

    return RunflectIdGenerator()


def _collecting_processor(processor_base: type):
    """Collect SDK ReadableSpans without invoking an exporter from SDK callbacks."""

    class CollectingProcessor(processor_base):
        def __init__(self):
            super().__init__()
            self.spans: list[Any] = []

        def on_start(self, span: Any, parent_context: Any = None) -> None:
            return None

        def on_end(self, span: Any) -> None:
            self.spans.append(span)

        def shutdown(self) -> None:
            return None

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            return True

    return CollectingProcessor()


def _load_trace(run_id: str, db_path: Path) -> tuple[int, list[dict[str, Any]], int, int]:
    try:
        parsed_run_id = uuid.UUID(run_id)
    except (ValueError, TypeError, AttributeError):
        raise TraceExportError("run identifier is invalid") from None
    trace_id = parsed_run_id.int
    if trace_id == 0:
        raise TraceExportError("run identifier is invalid")
    try:
        db = sqlite3.connect(
            f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=10
        )
        db.row_factory = sqlite3.Row
        try:
            run = db.execute(
                "SELECT run_id,status,ended_at FROM runs WHERE run_id=?", (run_id,)
            ).fetchone()
            if run is None:
                raise TraceExportError("recorded run was not found")
            if run["status"] == "running" or run["ended_at"] is None:
                raise TraceExportError("recorded run is incomplete")
            rows = db.execute(
                """SELECT span_id,parent_span_id,name,started_at,ended_at,duration_ms,status,
                          error_type,attributes_json
                   FROM spans WHERE run_id=? ORDER BY started_at,span_id""",
                (run_id,),
            ).fetchall()
        finally:
            db.close()
    except TraceExportError:
        raise
    except sqlite3.Error:
        raise TraceExportError("recorded trace database could not be read") from None
    if not rows:
        raise TraceExportError("recorded run contains no spans")

    if run["status"] not in {"ok", "error", "cancelled"}:
        raise TraceExportError("recorded run has an invalid status")
    spans: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    mapped_ids: set[int] = set()
    dropped_metadata = 0
    for row in rows:
        span_id = row["span_id"]
        mapped_id = _span_id(span_id)
        if span_id in seen_ids or mapped_id in mapped_ids:
            raise TraceExportError("trace contains duplicate span identifiers")
        seen_ids.add(span_id)
        mapped_ids.add(mapped_id)
        if row["status"] not in {"ok", "error", "cancelled"} or row["ended_at"] is None:
            raise TraceExportError("recorded run contains an incomplete span")
        start_ns, end_ns = _time_ns(row["started_at"]), _time_ns(row["ended_at"])
        if end_ns < start_ns:
            raise TraceExportError("trace contains an invalid time range")
        duration = row["duration_ms"]
        if isinstance(duration, bool) or not isinstance(duration, (int, float)) or not math.isfinite(duration) or duration < 0:
            duration = None
            dropped_metadata += 1
        name, name_ok = _safe_text(row["name"], fallback="runflect.span")
        if not name_ok:
            dropped_metadata += 1
        attributes, dropped = _safe_attributes(row["attributes_json"])
        dropped_metadata += dropped
        error_type = row["error_type"]
        if not isinstance(error_type, str) or not _ERROR_TYPE.fullmatch(error_type):
            error_type = None
            if row["status"] == "error":
                dropped_metadata += 1
        else:
            attributes.setdefault("error.type", error_type)
        attributes["runflect.status"] = row["status"]
        if duration is not None:
            attributes["runflect.duration_ms"] = float(duration)
        spans.append({
            "source_id": span_id,
            "span_id": mapped_id,
            "parent_source_id": row["parent_span_id"],
            "name": name,
            "start_ns": start_ns,
            "end_ns": end_ns,
            "status": row["status"],
            "error_type": error_type,
            "attributes": attributes,
        })
    known_ids = {span["source_id"] for span in spans}
    orphaned = sum(
        span["parent_source_id"] is not None and span["parent_source_id"] not in known_ids
        for span in spans
    )
    # Export parents before children even when timestamp precision ties or data was reordered.
    by_id = {span["source_id"]: span for span in spans}
    ordered: list[dict[str, Any]] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(span: dict[str, Any]) -> None:
        source_id = span["source_id"]
        if source_id in visited:
            return
        if source_id in visiting:
            raise TraceExportError("trace contains a parent cycle")
        visiting.add(source_id)
        parent = by_id.get(span["parent_source_id"])
        if parent is not None:
            visit(parent)
        visiting.remove(source_id)
        visited.add(source_id)
        ordered.append(span)

    for span in spans:
        visit(span)
    return trace_id, ordered, dropped_metadata, orphaned


def export_trace(
    run_id: str,
    exporter: Any,
    *,
    db_path: str | Path | None = None,
) -> TraceExportResult:
    """Export one completed SQLite trace using a caller-supplied OpenTelemetry exporter.

    Only bounded, allowlisted scalar attributes are exported. Inputs, outputs, exception
    messages, policy events, and policy contents are never loaded into the export path.
    Successful exports are deduplicated per exporter object and database/run for this
    process. A failed or partial export is not recorded as successful.
    """
    if not callable(getattr(exporter, "export", None)):
        raise TypeError("exporter must provide the OpenTelemetry SpanExporter export() method")
    otel = _load_otel()
    db = Path(db_path).expanduser() if db_path is not None else default_db_path()
    cache_key = (str(db.resolve()), str(run_id))
    exporter_key = id(exporter)
    with _EXPORT_LOCK:
        cached = _EXPORTED.get(exporter_key)
        if cached is not None and _exporter_for(cached) is exporter and cache_key in cached[1]:
            return TraceExportResult(str(run_id), 0, already_exported=True)
        provider = None
        try:
            trace_id, spans, dropped, orphaned = _load_trace(str(run_id), db)
            span_ids = [span["span_id"] for span in spans]
            if len(span_ids) != len(set(span_ids)):
                raise TraceExportError("trace contains duplicate mapped span identifiers")
            provider = otel["TracerProvider"](
                resource=otel["Resource"](attributes={"service.name": "runflect"}),
                id_generator=_id_generator(otel["IdGenerator"], trace_id, span_ids),
                shutdown_on_exit=False,
            )
            collector = _collecting_processor(otel["SpanProcessor"])
            provider.add_span_processor(collector)
            tracer = provider.get_tracer("runflect", "0.1.0")
            contexts: dict[str, Any] = {}
            for item in spans:
                parent_id = item["parent_source_id"]
                parent_context = otel["Context"]()
                if parent_id in contexts:
                    parent_context = otel["set_span_in_context"](
                        otel["NonRecordingSpan"](contexts[parent_id]), parent_context
                    )
                span = tracer.start_span(
                    item["name"],
                    context=parent_context,
                    kind=otel["SpanKind"].INTERNAL,
                    attributes=item["attributes"],
                    start_time=item["start_ns"],
                )
                context = span.get_span_context()
                contexts[item["source_id"]] = context
                if item["status"] == "ok":
                    span.set_status(otel["Status"](otel["StatusCode"].OK))
                elif item["status"] == "error":
                    span.set_status(otel["Status"](
                        otel["StatusCode"].ERROR, item["error_type"]
                    ))
                # OpenTelemetry has no CANCELLED status. Retain it in runflect.status
                # without falsely classifying cancellation as an application error.
                span.end(end_time=item["end_ns"])
            if len(collector.spans) != len(spans):
                raise TraceExportError("OpenTelemetry SDK did not record every source span")
            provider.shutdown()
            provider = None
            result = exporter.export(collector.spans)
            if result != otel["SpanExportResult"].SUCCESS:
                raise TraceExportError("OpenTelemetry exporter reported an unsuccessful export")
            existing = _EXPORTED.get(exporter_key)
            if existing is None or _exporter_for(existing) is not exporter:
                try:
                    reference = weakref.ref(
                        exporter,
                        lambda collected, key=exporter_key: _forget_exporter(collected, key),
                    )
                except TypeError:
                    reference = exporter
                _EXPORTED[exporter_key] = (reference, set())
            _EXPORTED[exporter_key][1].add(cache_key)
            return TraceExportResult(str(run_id), len(spans), False, dropped, orphaned)
        except TraceExportError:
            raise
        except OpenTelemetryDependencyError:
            raise
        except Exception:
            # Exporter exceptions can include arbitrary backend diagnostics or user data.
            raise TraceExportError("OpenTelemetry trace export failed") from None
        finally:
            if provider is not None:
                provider.shutdown()

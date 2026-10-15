"""Small context-manager API for recording nested execution spans."""

from __future__ import annotations

import contextvars
import json
import math
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import storage

_current_span: contextvars.ContextVar["Span | None"] = contextvars.ContextVar(
    "runflect_current_span", default=None
)
_SECRET_KEY = re.compile(
    r"password|passwd|secret|credential|api[_-]?key|private[_-]?key|"
    r"access[_-]?token|auth(?:orization)?|cookie|bearer",
    re.I,
)
_REDACTED = "[REDACTED]"
_ATTRIBUTE_KEYS = {
    "operation.type", "framework.name", "framework.version", "node.name",
    "tool.name", "tool.call_id", "model.name", "model.provider", "error.type",
    "execution.status", "component.id", "runflect.capture.input",
    "runflect.capture.output", "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens", "gen_ai.usage.total_tokens",
}
_TOKEN_ATTRIBUTE_KEYS = {
    "gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens", "gen_ai.usage.total_tokens",
}
MAX_CAPTURED_PAYLOAD_BYTES = 64 * 1024
MAX_ERROR_MESSAGE_CHARS = 4096
_CAPTURE_STATES = {"captured", "omitted_size_limit", "omitted_unserializable"}
_SUSPICIOUS_ATTRIBUTE_VALUE = re.compile(
    r"(?i)(?:\bbearer\s+\S+|\b(?:api[_-]?key|password|passwd|secret|token|credential)"
    r"\s*[:=]\s*\S+|\bsk-[a-z0-9_-]{12,}\b|\bgh[pousr]_[a-z0-9]{12,}\b)"
)
_COMPONENT_ID = re.compile(r"^[^\x00-\x1f\x7f\\]{1,300}$")
_SENSITIVE_COMPONENT_ID = re.compile(
    r"(?i)(?:password|passwd|secret|credential|api[_-]?key|private[_-]?key|access[_-]?token|bearer)"
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _status_for_exception(error: BaseException | None) -> str:
    if error is not None and type(error).__name__ == "CancelledError":
        return "cancelled"
    return "error"


def _redact(value: Any, enabled: bool = True) -> Any:
    if not enabled:
        return value
    if isinstance(value, dict):
        return {
            str(key): _REDACTED if _SECRET_KEY.search(str(key)) else _redact(item, enabled)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact(item, enabled) for item in value]
    return value


def _validated_attributes(attributes: dict[str, Any] | None) -> dict[str, str | int | float | bool]:
    """Keep only the small, documented set of bounded scalar attributes."""
    if attributes is None:
        return {}
    if not isinstance(attributes, dict):
        raise TypeError("attributes must be a dictionary of supported scalar values")
    result: dict[str, str | int | float | bool] = {}
    for key, value in attributes.items():
        if key not in _ATTRIBUTE_KEYS:
            continue
        if key in _TOKEN_ATTRIBUTE_KEYS and (type(value) is not int or not 0 <= value <= 1_000_000_000_000):
            continue
        if key in {"runflect.capture.input", "runflect.capture.output"}:
            if not isinstance(value, str) or value not in _CAPTURE_STATES:
                continue
        if isinstance(value, str):
            if key == "component.id":
                try:
                    component_id = _validated_component_id(value)
                except ValueError:
                    continue
                if component_id is not None:
                    result[key] = component_id
                continue
            maximum = 300 if key == "component.id" else 256
            if len(value) <= maximum and not _SUSPICIOUS_ATTRIBUTE_VALUE.search(value):
                result[key] = value
        elif isinstance(value, bool):
            result[key] = value
        elif isinstance(value, int):
            result[key] = value
        elif isinstance(value, float) and math.isfinite(value):
            result[key] = value
    return result


def _validated_component_id(component_id: str | None) -> str | None:
    """Validate a scanner graph identifier without deriving one from a name."""
    if component_id is None:
        return None
    if not isinstance(component_id, str):
        raise TypeError("component_id must be a scanner component identifier string")
    path_parts = component_id.split("/")
    if component_id.startswith("file:"):
        path_parts = component_id[5:].split("/")
    if (not _COMPONENT_ID.fullmatch(component_id) or _SUSPICIOUS_ATTRIBUTE_VALUE.search(component_id)
            or _SENSITIVE_COMPONENT_ID.search(component_id)
            or any(part in {".", ".."} for part in path_parts)):
        raise ValueError("component_id must be a bounded safe scanner component identifier")
    return component_id


def default_db_path() -> Path:
    override = os.environ.get("RUNFLECT_DB")
    return Path(override).expanduser() if override else Path.home() / ".runflect" / "traces.sqlite3"


class Run:
    """A recorded execution. Use it as a context manager."""

    def __init__(
        self,
        name: str,
        db_path: str | Path | None = None,
        *,
        redact: bool = True,
        capture_error_messages: bool = False,
    ):
        self.name = name
        self.run_id = str(uuid.uuid4())
        self.db_path = Path(db_path).expanduser() if db_path else default_db_path()
        self.redact = redact
        self.capture_error_messages = capture_error_messages
        self.started_at = _now()
        self._started = time.perf_counter()
        self._parent_token: contextvars.Token | None = None

    def __enter__(self) -> "Run":
        self._persist_start()
        self._parent_token = _current_span.set(None)
        return self

    async def __aenter__(self) -> "Run":
        import asyncio

        await asyncio.to_thread(self._persist_start)
        self._parent_token = _current_span.set(None)
        return self

    def _persist_start(self) -> None:
        with storage.connection(self.db_path) as connection:
            connection.execute(
                "INSERT INTO runs(run_id,schema_version,name,started_at,status) VALUES(?,?,?,?,?)",
                (self.run_id, storage.SCHEMA_VERSION, self.name, self.started_at, "running"),
            )

    def __exit__(self, exc_type, exc, tb) -> bool:
        status = _status_for_exception(exc) if exc is not None else "ok"
        self._persist_end(status)
        if self._parent_token is not None:
            _current_span.reset(self._parent_token)
        return False

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        import asyncio

        status = _status_for_exception(exc) if exc is not None else "ok"
        await asyncio.to_thread(self._persist_end, status)
        if self._parent_token is not None:
            _current_span.reset(self._parent_token)
        return False

    def _persist_end(self, status: str) -> None:
        with storage.connection(self.db_path) as connection:
            connection.execute(
                "UPDATE runs SET ended_at=?,status=? WHERE run_id=?",
                (_now(), status, self.run_id),
            )

    def span(
        self,
        name: str,
        *,
        input: Any = None,
        parent_span_id: str | None = None,
        parent_from_context: bool = True,
        attributes: dict[str, Any] | None = None,
        component_id: str | None = None,
    ) -> "Span":
        return Span(
            self,
            name,
            input=input,
            parent_span_id=parent_span_id,
            parent_from_context=parent_from_context,
            attributes=attributes,
            component_id=component_id,
        )


class Span:
    """A single operation within a run; parentage follows context propagation."""

    def __init__(
        self,
        run: Run,
        name: str,
        *,
        input: Any = None,
        parent_span_id: str | None = None,
        parent_from_context: bool = True,
        attributes: dict[str, Any] | None = None,
        component_id: str | None = None,
    ):
        self.run = run
        self.name = name
        self.span_id = str(uuid.uuid4())
        current = _current_span.get()
        contextual_parent = current.span_id if current and current.run is run else None
        self.parent_span_id = contextual_parent if parent_from_context else parent_span_id
        self.input_json, self.input_capture_state = _capture_payload(input, run.redact)
        self.output: Any = None
        self.output_json: str | None = None
        self.output_capture_state: str | None = None
        self.started_at = _now()
        self._started = 0.0
        self._token: contextvars.Token | None = None
        self._started_once = False
        self._finished = False
        self.attributes = _validated_attributes(attributes)
        if self.input_capture_state is not None:
            self.attributes["runflect.capture.input"] = self.input_capture_state
        explicit_component_id = _validated_component_id(component_id)
        if explicit_component_id is not None:
            self.attributes["component.id"] = explicit_component_id

    def __enter__(self) -> "Span":
        self.start(contextual=True)
        return self

    def start(self, *, contextual: bool = False) -> "Span":
        """Persist the start once; callback adapters can manage overlapping spans explicitly."""
        if self._started_once:
            return self
        self._started = time.perf_counter()
        self.started_at = _now()
        with storage.connection(self.run.db_path) as connection:
            connection.execute(
                """INSERT INTO spans(span_id,run_id,parent_span_id,schema_version,name,
                   started_at,status,input_json,attributes_json) VALUES(?,?,?,?,?,?,?,?,?)""",
                (
                    self.span_id, self.run.run_id, self.parent_span_id,
                    storage.SCHEMA_VERSION, self.name, self.started_at, "running",
                    self.input_json,
                    storage.encode(self.attributes) if self.attributes else None,
                ),
            )
        self._started_once = True
        if contextual:
            self._token = _current_span.set(self)
        return self

    def set_output(self, value: Any) -> None:
        self.output_json, self.output_capture_state = _capture_payload(value, self.run.redact)

    def set_attributes(self, attributes: dict[str, Any]) -> None:
        """Add validated typed attributes from an observed execution event."""
        self.attributes.update(_validated_attributes(attributes))

    def finish(
        self,
        error: BaseException | None = None,
        *,
        capture_error_message: bool | None = None,
    ) -> None:
        """Persist one terminal event. Repeated callback terminal events are ignored."""
        if not self._started_once or self._finished:
            return
        duration_ms = (time.perf_counter() - self._started) * 1000
        should_capture_message = (
            self.run.capture_error_messages
            if capture_error_message is None
            else capture_error_message
        )
        error_message = None
        if error is not None and should_capture_message:
            message = _redact(str(error), self.run.redact)
            if isinstance(message, str) and len(message) <= MAX_ERROR_MESSAGE_CHARS:
                error_message = message
        if self.output_capture_state is not None:
            self.attributes["runflect.capture.output"] = self.output_capture_state
        with storage.connection(self.run.db_path) as connection:
            connection.execute(
                """UPDATE spans SET ended_at=?,duration_ms=?,status=?,output_json=?,
                   error_type=?,error_message=?,attributes_json=? WHERE span_id=?""",
                (
                    _now(), duration_ms, _status_for_exception(error) if error is not None else "ok",
                    self.output_json,
                    type(error).__name__ if error is not None else None,
                    error_message,
                    storage.encode(_validated_attributes({
                        **self.attributes,
                        "error.type": type(error).__name__ if error is not None else self.attributes.get("error.type"),
                        "execution.status": _status_for_exception(error) if error is not None else "ok",
                    })),
                    self.span_id,
                ),
            )
        self._finished = True

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.finish(exc)
        if self._token is not None:
            _current_span.reset(self._token)
        return False


def run(
    name: str,
    db_path: str | Path | None = None,
    *,
    redact: bool = True,
    capture_error_messages: bool = False,
) -> Run:
    """Create a recorded run with secret-key redaction and no error-message capture by default.

    Explicit input/output payloads are individually capped at 64 KiB after JSON
    encoding. Oversized or non-serializable payloads are omitted and identified by
    a safe ``runflect.capture.*`` span attribute.
    """
    return Run(
        name,
        db_path,
        redact=redact,
        capture_error_messages=capture_error_messages,
    )


def _capture_payload(value: Any, redact: bool) -> tuple[str | None, str | None]:
    if value is None:
        return None, None
    parts: list[str] = []
    size = 0
    visited = 0
    active_containers: set[int] = set()

    class OmittedPayload(Exception):
        def __init__(self, state: str):
            self.state = state

    def emit(fragment: str) -> None:
        nonlocal size
        try:
            fragment_size = len(fragment.encode("utf-8"))
        except UnicodeError:
            raise OmittedPayload("omitted_unserializable") from None
        if size + fragment_size > MAX_CAPTURED_PAYLOAD_BYTES:
            raise OmittedPayload("omitted_size_limit")
        parts.append(fragment)
        size += fragment_size

    def encode(item: Any, depth: int = 0) -> None:
        nonlocal visited
        visited += 1
        if visited > 10_000 or depth > 64:
            raise OmittedPayload("omitted_unserializable")
        if item is None or isinstance(item, (bool, int, float)):
            if isinstance(item, float) and not math.isfinite(item):
                raise OmittedPayload("omitted_unserializable")
            emit(json.dumps(item, ensure_ascii=False, separators=(",", ":"), allow_nan=False))
        elif isinstance(item, str):
            if len(item) > MAX_CAPTURED_PAYLOAD_BYTES:
                raise OmittedPayload("omitted_size_limit")
            emit(json.dumps(item, ensure_ascii=False, separators=(",", ":"), allow_nan=False))
        elif isinstance(item, dict):
            identity = id(item)
            if identity in active_containers:
                raise OmittedPayload("omitted_unserializable")
            active_containers.add(identity)
            try:
                emit("{")
                for index, (key, child) in enumerate(item.items()):
                    if not isinstance(key, str):
                        raise OmittedPayload("omitted_unserializable")
                    if len(key) > MAX_CAPTURED_PAYLOAD_BYTES:
                        raise OmittedPayload("omitted_size_limit")
                    if index:
                        emit(",")
                    emit(json.dumps(key, ensure_ascii=False, separators=(",", ":")))
                    emit(":")
                    if redact and _SECRET_KEY.search(key):
                        emit(json.dumps(_REDACTED))
                    else:
                        encode(child, depth + 1)
                emit("}")
            finally:
                active_containers.remove(identity)
        elif isinstance(item, (list, tuple)):
            identity = id(item)
            if identity in active_containers:
                raise OmittedPayload("omitted_unserializable")
            active_containers.add(identity)
            try:
                emit("[")
                for index, child in enumerate(item):
                    if index:
                        emit(",")
                    encode(child, depth + 1)
                emit("]")
            finally:
                active_containers.remove(identity)
        else:
            raise OmittedPayload("omitted_unserializable")

    try:
        encode(value)
    except OmittedPayload as omitted:
        return None, omitted.state
    except (RecursionError, TypeError, ValueError, OverflowError, UnicodeError):
        return None, "omitted_unserializable"
    return "".join(parts), "captured"

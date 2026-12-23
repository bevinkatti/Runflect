"""Allowlists, redaction patterns, and value sanitizers for API responses."""

from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

DEFAULT_ORIGINS = ("http://localhost:3000", "http://127.0.0.1:3000")
DEFAULT_HOSTS = ("localhost", "localhost:8765", "127.0.0.1", "127.0.0.1:8765", "[::1]", "[::1]:8765")
_STATUS = {"running", "ok", "error", "cancelled"}
_DECISION = {"allow", "deny", "approval_required"}
_OUTCOME = {"blocked", "awaiting_approval", "pending", "succeeded", "failed", "cancelled", "policy_error"}
_SAFE_ATTRIBUTES = {
    "operation.type", "framework.name", "framework.version", "node.name",
    "tool.name", "tool.call_id", "model.name", "model.provider", "error.type",
    "execution.status", "component.id", "runflect.capture.input",
    "runflect.capture.output", "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens", "gen_ai.usage.total_tokens",
}
_TOKEN_ATTRIBUTES = {
    "gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens", "gen_ai.usage.total_tokens",
}
_SECRET_TEXT = re.compile(
    r"(?i)(?:\bbearer\s+\S+|\b(?:api[_-]?key|password|passwd|secret|token|credential)\s*[:=]\s*\S+|\bsk-[a-z0-9_-]{12,}\b|\bgh[pousr]_[a-z0-9]{12,}\b)"
)
_SENSITIVE_COMPONENT_ID = re.compile(
    r"(?i)(?:password|passwd|secret|credential|api[_-]?key|private[_-]?key|access[_-]?token|bearer)"
)
_ERROR_TYPE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,127}$")
_SAFE_POLICY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_COMPONENT_ID = re.compile(r"^[^\x00-\x1f\x7f\\]{1,300}$")
_BENCH_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.: -]{0,119}$")
_CAPTURE_STATES = {"captured", "omitted_size_limit", "omitted_unserializable"}


def _safe_label(value: Any, fallback: str, limit: int = 180) -> str:
    if not isinstance(value, str) or not value or len(value) > limit or _SECRET_TEXT.search(value):
        return fallback
    return value


def _safe_identifier(value: Any, fallback: str = "unknown") -> str:
    if isinstance(value, str) and _SAFE_POLICY_ID.fullmatch(value) and not _SECRET_TEXT.search(value):
        return value
    return fallback


def _safe_error_type(value: Any) -> str | None:
    return value if isinstance(value, str) and _ERROR_TYPE.fullmatch(value) else None


def _safe_uuid(value: Any) -> str | None:
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        return None


def _safe_timestamp(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 64:
        return "unknown"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return "unknown"
        return parsed.isoformat()
    except (ValueError, OverflowError):
        return "unknown"


def _safe_relative_path(value: Any) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 500 or "\\" in value:
        return None
    if value.startswith("/") or re.match(r"^[A-Za-z]:", value) or any(part in {"", ".", ".."} for part in value.split("/")):
        return None
    if _SECRET_TEXT.search(value):
        return None
    return value


def _scan_label(value: Any, limit: int = 240) -> str | None:
    if not isinstance(value, str) or not value or len(value) > limit or _SECRET_TEXT.search(value):
        return None
    return value


def _scan_integer(value: Any, *, maximum: int = 10_000_000) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= maximum else 0


def _safe_attributes(value: Any) -> dict[str, str | int | float | bool]:
    if not isinstance(value, str):
        return {}
    try:
        parsed = json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    clean: dict[str, str | int | float | bool] = {}
    for key, item in parsed.items():
        if key not in _SAFE_ATTRIBUTES:
            continue
        if key in _TOKEN_ATTRIBUTES and (type(item) is not int or not 0 <= item <= 1_000_000_000_000):
            continue
        if isinstance(item, str):
            if key.startswith("runflect.capture.") and item not in _CAPTURE_STATES:
                continue
            maximum = 300 if key == "component.id" else 256
            if (len(item) <= maximum and not _SECRET_TEXT.search(item)
                    and not (key == "component.id" and _SENSITIVE_COMPONENT_ID.search(item))):
                if key == "component.id" and (
                    not _COMPONENT_ID.fullmatch(item)
                    or any(part in {".", ".."} for part in item.split("/"))
                ):
                    continue
                clean[key] = item
        elif isinstance(item, (bool, int)):
            clean[key] = item
        elif isinstance(item, float) and math.isfinite(item):
            clean[key] = item
    return clean


def _elapsed_ms(start: Any, end: Any) -> float | None:
    if not isinstance(start, str) or not isinstance(end, str):
        return None
    try:
        first = datetime.fromisoformat(start.replace("Z", "+00:00"))
        last = datetime.fromisoformat(end.replace("Z", "+00:00"))
        if first.tzinfo is None or last.tzinfo is None:
            return None
        elapsed = (last - first).total_seconds() * 1000
        return round(elapsed, 3) if elapsed >= 0 else None
    except (ValueError, OverflowError):
        return None


def _parse_aware_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None

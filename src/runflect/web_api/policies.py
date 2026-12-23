"""Policy event and decision count queries for the local web API."""

from __future__ import annotations

import sqlite3
from typing import Any

from .models import PolicyEvent
from .sanitizers import (
    _DECISION,
    _OUTCOME,
    _safe_error_type,
    _safe_identifier,
    _safe_label,
    _safe_timestamp,
    _safe_uuid,
)


def _event(row: sqlite3.Row) -> PolicyEvent | None:
    event_id = _safe_uuid(row["event_id"])
    if event_id is None:
        return None
    decision = row["decision"] if row["decision"] in _DECISION else "unknown"
    outcome = row["outcome"] if row["outcome"] in _OUTCOME else "unknown"
    executed = row["executed"] if row["executed"] in (0, 1) else None
    return PolicyEvent(
        event_id=event_id, run_id=_safe_uuid(row["run_id"]) if row["run_id"] else None,
        tool_name=_safe_identifier(row["tool_name"]), decision=decision,
        reason_code=_safe_identifier(row["reason_code"], "unknown_reason"),
        policy_id=_safe_identifier(row["policy_id"]) if row["policy_id"] else None,
        policy_version=_safe_label(row["policy_version"], "", 128) or None,
        executed=bool(executed) if executed is not None else None,
        outcome=outcome, error_type=_safe_error_type(row["error_type"]), created_at=_safe_timestamp(row["created_at"]),
    )


def _policy_event_columns(db: sqlite3.Connection) -> bool:
    return "policy_events" in {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _event_list(rows: Any) -> list[PolicyEvent]:
    result = []
    for row in rows:
        event = _event(row)
        if event is not None:
            result.append(event)
    return result


def _counts(db: sqlite3.Connection) -> dict[str, int]:
    counts = {key: 0 for key in ("allow", "deny", "approval_required")}
    if not _policy_event_columns(db):
        return counts
    for row in db.execute("SELECT decision,COUNT(*) AS count FROM policy_events GROUP BY decision"):
        if row["decision"] in counts:
            counts[row["decision"]] = row["count"]
    return counts

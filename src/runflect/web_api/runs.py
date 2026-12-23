"""Run summary and span hierarchy builders for the local web API."""

from __future__ import annotations

import math
import sqlite3

from .models import RunSummary, SpanNode
from .sanitizers import (
    _STATUS,
    _elapsed_ms,
    _safe_attributes,
    _safe_error_type,
    _safe_label,
    _safe_timestamp,
    _safe_uuid,
)


def _run_summary(db: sqlite3.Connection, row: sqlite3.Row) -> RunSummary:
    run_id = _safe_uuid(row["run_id"])
    if run_id is None:
        raise ValueError("invalid run identifier")
    counts = db.execute(
        "SELECT COUNT(*) AS total, SUM(CASE WHEN status='error' THEN 1 ELSE 0 END) AS failed FROM spans WHERE run_id=?",
        (run_id,),
    ).fetchone()
    status = row["status"] if row["status"] in _STATUS else "unknown"
    return RunSummary(
        run_id=run_id,
        name=_safe_label(row["name"], "Recorded run"),
        started_at=_safe_timestamp(row["started_at"]),
        ended_at=_safe_timestamp(row["ended_at"]) if row["ended_at"] else None, status=status,
        duration_ms=_elapsed_ms(row["started_at"], row["ended_at"]),
        span_count=counts["total"] or 0, failed_span_count=counts["failed"] or 0,
    )


def _tree(db: sqlite3.Connection, run_id: str) -> tuple[list[SpanNode], list[sqlite3.Row]]:
    columns = {row[1] for row in db.execute("PRAGMA table_info(spans)")}
    optional = [name for name in ("error_type", "attributes_json") if name in columns]
    select = "span_id,parent_span_id,name,started_at,ended_at,duration_ms,status" + ("," + ",".join(optional) if optional else "")
    rows = db.execute(f"SELECT {select} FROM spans WHERE run_id=? ORDER BY started_at,span_id", (run_id,)).fetchall()
    nodes: dict[str, SpanNode] = {}
    parents: dict[str, str | None] = {}
    for row in rows:
        span_id = _safe_uuid(row["span_id"])
        if span_id is None:
            continue
        parent_span_id = _safe_uuid(row["parent_span_id"]) if row["parent_span_id"] else None
        raw_status = row["status"]
        attrs = _safe_attributes(row["attributes_json"]) if "attributes_json" in row.keys() else {}
        duration = row["duration_ms"]
        if isinstance(duration, bool) or not isinstance(duration, (int, float)) or not math.isfinite(duration) or duration < 0:
            duration = _elapsed_ms(row["started_at"], row["ended_at"])
        nodes[span_id] = SpanNode(
            span_id=span_id, parent_span_id=parent_span_id,
            name=_safe_label(row["name"], "Recorded span"), started_at=row["started_at"],
            ended_at=row["ended_at"], duration_ms=duration,
            status=raw_status if raw_status in _STATUS else "unknown",
            error_type=_safe_error_type(row["error_type"]) if "error_type" in row.keys() else None,
            attributes=attrs, children=[],
        )
        parents[span_id] = parent_span_id
    roots: list[SpanNode] = []
    for span_id, node in nodes.items():
        parent_id = parents[span_id]
        parent = nodes.get(parent_id) if parent_id else None
        if parent is not None and parent is not node:
            parent.children.append(node)
        else:
            roots.append(node)
    return roots, rows

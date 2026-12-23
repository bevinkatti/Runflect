"""Run listing and trace inspection CLI commands."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .. import storage
from ..recorder import default_db_path
from ..terminal import color_enabled, paint, table, terminal_width
from .common import _database_exists, _emit, _print_detail, _safe_cli_value


def _list(args: argparse.Namespace) -> int:
    db = Path(args.db).expanduser() if args.db else default_db_path()
    if not _database_exists(db):
        if args.json:
            _emit({"database_state": "missing", "database_path": str(db), "runs": [], "next_offset": None}, True)
        else:
            print(f"No trace database found at {db}.", file=sys.stderr)
            print("Create a trace with 'python examples/quickstart.py' from a source checkout.", file=sys.stderr)
        return 2
    with storage.connection(db) as connection:
        clauses = []
        values: list[object] = []
        if args.status:
            clauses.append("r.status=?")
            values.append(args.status)
        if args.name:
            clauses.append("r.name LIKE ? ESCAPE '\\'")
            escaped = args.name.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            values.append(f"%{escaped}%")
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sort = {"started": "r.started_at", "name": "r.name", "status": "r.status"}[args.sort]
        direction = "ASC" if args.ascending else "DESC"
        rows = connection.execute(
            f"""SELECT r.run_id,r.name,r.started_at,r.ended_at,r.status,
                      COUNT(s.span_id) AS span_count,
                      CASE WHEN r.ended_at IS NULL THEN NULL
                           ELSE (julianday(r.ended_at)-julianday(r.started_at))*86400000 END AS duration_ms
               FROM runs r LEFT JOIN spans s ON s.run_id=r.run_id{where}
               GROUP BY r.run_id ORDER BY {sort} {direction}, r.run_id LIMIT ? OFFSET ?""",
            (*values, args.limit, args.offset),
        ).fetchall()
        total = connection.execute(f"SELECT COUNT(*) FROM runs r{where}", values).fetchone()[0]
    result = [{
        "run_id": row["run_id"], "name": _safe_cli_value(row["name"]), "started_at": row["started_at"],
        "status": row["status"], "span_count": row["span_count"],
        "duration_ms": round(row["duration_ms"], 3) if row["duration_ms"] is not None else None,
    } for row in rows]
    if args.json:
        _emit({"database_state": "available" if total else "empty", "database_path": str(db),
               "total": total, "limit": args.limit, "offset": args.offset, "runs": result,
               "next_offset": args.offset + len(result) if args.offset + len(result) < total else None}, True)
        return 0
    if not rows:
        if total:
            print(f"No runs on this page (offset {args.offset}; {total} total). Try a smaller --offset.")
        else:
            print(f"No runs recorded in {db}. Run 'python examples/quickstart.py' from a source checkout to create a trace.")
        return 0
    terminal_rows = [[row["run_id"][:12], row["status"], row["started_at"],
                      f"{row['duration_ms']:.1f} ms" if row["duration_ms"] is not None else "running",
                      row["span_count"], _safe_cli_value(row["name"])] for row in rows]
    print(table(["id", "status", "started", "duration", "spans", "name"], terminal_rows,
                widths=(12, 10, 25, 12, 7, max(16, terminal_width() - 87)),
                no_color=getattr(args, "no_color", False)))
    print(f"\nShowing {len(result)} of {total} run(s). Use --offset {args.offset + len(result)} for the next page.")
    return 0


def _show(args: argparse.Namespace) -> int:
    db = Path(args.db).expanduser() if args.db else default_db_path()
    if not _database_exists(db):
        if args.json:
            _emit({"error": "database_missing", "database_path": str(db), "run_id": args.run_id}, True)
        else:
            print(f"No trace database found at {db}. Create a trace with the quickstart example first.", file=sys.stderr)
        return 2
    with storage.connection(db) as connection:
        run_row = connection.execute(
            """SELECT *,CASE WHEN ended_at IS NULL THEN NULL
                      ELSE (julianday(ended_at)-julianday(started_at))*86400000 END AS duration_ms
               FROM runs WHERE run_id=?""", (args.run_id,)
        ).fetchone()
        if run_row is None:
            if args.json:
                _emit({"error": "run_not_found", "run_id": args.run_id, "database_path": str(db)}, True)
            else:
                print(f"Run not found: {args.run_id}. Use 'runflect list' to see recorded runs.", file=sys.stderr)
            return 2
        spans = connection.execute(
            "SELECT * FROM spans WHERE run_id=? ORDER BY started_at,span_id LIMIT ?",
            (args.run_id, args.span_limit + 1),
        ).fetchall()
        policy_events = connection.execute(
            """SELECT tool_name,decision,reason_code,policy_id,approval_requested,
               approval_supplied,executed,outcome,error_type FROM policy_events
               WHERE run_id=? ORDER BY created_at,event_id LIMIT ?""",
            (args.run_id, args.span_limit + 1),
        ).fetchall()
    truncated = len(spans) > args.span_limit
    spans = spans[:args.span_limit]
    events_truncated = len(policy_events) > args.span_limit
    policy_events = policy_events[:args.span_limit]
    if args.json:
        run_data = {key: run_row[key] for key in ("run_id", "name", "started_at", "ended_at", "status")}
        run_data["name"] = _safe_cli_value(run_data["name"])
        run_data["duration_ms"] = round(run_row["duration_ms"], 3) if run_row["duration_ms"] is not None else None
        span_data = []
        for span in spans:
            item = {key: span[key] for key in ("span_id", "parent_span_id", "name", "started_at", "ended_at", "duration_ms", "status", "error_type")}
            item["name"] = _safe_cli_value(item["name"])
            for label, field in (("input", "input_json"), ("output", "output_json"), ("attributes", "attributes_json")):
                try:
                    item[label] = _safe_cli_value(json.loads(span[field])) if span[field] else None
                except (TypeError, json.JSONDecodeError):
                    item[label] = "[INVALID JSON]"
            span_data.append(item)
        events = [_safe_cli_value({key: event[key] for key in event.keys()}) for event in policy_events]
        _emit({"run": run_data, "spans": span_data, "policy_events": events,
               "spans_truncated": truncated, "policy_events_truncated": events_truncated}, True)
        return 0

    run_color = {"ok": "green", "error": "red", "cancelled": "yellow", "running": "cyan"}.get(run_row["status"], None)
    use_color = color_enabled(no_color=getattr(args, "no_color", False))
    print(paint(f"RUN {run_row['run_id']}", "cyan", enabled=use_color))
    print(f"{_safe_cli_value(run_row['name'])}  |  {paint(run_row['status'], run_color, enabled=use_color)}")
    run_duration = f"{run_row['duration_ms']:.1f} ms" if run_row["duration_ms"] is not None else "in progress"
    print(f"Started: {run_row['started_at']}  Duration: {run_duration}  |  {len(spans)} span(s)")
    if truncated:
        print(f"Showing first {args.span_limit} spans; increase --span-limit to inspect more.")
    by_id = {item["span_id"]: item for item in spans}
    for span in spans:
        depth = 0
        parent_id = span["parent_span_id"]
        visited = {span["span_id"]}
        while parent_id and parent_id in by_id and parent_id not in visited and depth < 20:
            visited.add(parent_id)
            depth += 1
            parent_id = by_id[parent_id]["parent_span_id"]
        duration = f"{span['duration_ms']:.1f} ms" if span["duration_ms"] is not None else "running"
        status_color = {"ok": "green", "error": "red", "cancelled": "yellow", "running": "cyan"}.get(span["status"])
        indent = "  " * depth
        print(f"{indent}- {_safe_cli_value(span['name'])} [{paint(span['status'], status_color, enabled=use_color)}, {duration}] ({span['span_id']})")
        for label, field in (("input", "input_json"), ("output", "output_json")):
            if span[field] is not None:
                try:
                    payload = json.dumps(_safe_cli_value(json.loads(span[field])), ensure_ascii=False, sort_keys=True)
                except (TypeError, json.JSONDecodeError):
                    payload = "[INVALID JSON]"
                _print_detail(indent, label, payload)
        if span["error_type"]:
            detail = span["error_type"]
            if span["error_message"] is not None:
                detail += f": {str(_safe_cli_value(span['error_message']))[:512]}"
            print(f"{indent}  error: {detail}")
        if span["attributes_json"]:
            try:
                attributes = _safe_cli_value(json.loads(span["attributes_json"]))
                rendered = json.dumps(attributes, ensure_ascii=False, sort_keys=True)
            except (TypeError, json.JSONDecodeError):
                rendered = "[INVALID JSON]"
            _print_detail(indent, "metadata", rendered)
    if policy_events:
        print("Policy decisions:")
        for event in policy_events:
            executed = "yes" if event["executed"] == 1 else "no" if event["executed"] == 0 else "pending"
            policy = f" policy={event['policy_id']}" if event["policy_id"] else ""
            approval = (
                f" approval_requested={bool(event['approval_requested'])}"
                f" approval_supplied={bool(event['approval_supplied'])}"
            )
            error = f" error={event['error_type']}" if event["error_type"] else ""
            print(
                f"- {_safe_cli_value(event['tool_name'])}: {event['decision']} ({event['reason_code']})"
                f" outcome={event['outcome']} executed={executed}{policy}{approval}{error}"
            )
        if events_truncated:
            print(f"Showing first {args.span_limit} policy events; increase --span-limit to inspect more.")
    return 0

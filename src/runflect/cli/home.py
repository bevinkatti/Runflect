"""Terminal homepage command for Runflect CLI."""

from __future__ import annotations

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path

from .. import __version__
from ..recorder import default_db_path
from ..terminal import color_enabled, paint, table, terminal_width
from .common import _emit, _project_links, _safe_cli_value


def _homepage_data(path: Path) -> dict:
    """Inspect the configured trace database without creating or migrating it."""
    try:
        path.stat()
    except FileNotFoundError:
        return {"database_state": "missing", "database_path": str(path), "recent_runs": []}
    except OSError:
        return {"database_state": "error", "database_path": str(path), "recent_runs": []}
    try:
        uri = path.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=2)) as connection:
            connection.row_factory = sqlite3.Row
            present = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='runs'"
            ).fetchone()
            if not present:
                return {"database_state": "empty", "database_path": str(path), "recent_runs": []}
            total = connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            rows = connection.execute(
                """SELECT r.run_id,r.name,r.started_at,r.status,COUNT(s.span_id) AS span_count
                   FROM runs r LEFT JOIN spans s ON s.run_id=r.run_id
                   GROUP BY r.run_id ORDER BY r.started_at DESC LIMIT 5"""
            ).fetchall()
        return {
            "database_state": "available" if total else "empty",
            "database_path": str(path),
            "run_count": total,
            "recent_runs": [{**dict(row), "name": _safe_cli_value(row["name"])} for row in rows],
        }
    except (sqlite3.Error, OSError, ValueError):
        return {"database_state": "error", "database_path": str(path), "recent_runs": []}


def _homepage(args: argparse.Namespace) -> int:
    path = Path(args.db).expanduser() if args.db else default_db_path()
    data = _homepage_data(path)
    if args.json:
        _emit(data, True)
        return 1 if data["database_state"] == "error" else 0

    use_color = color_enabled(no_color=getattr(args, "no_color", False))
    print(paint(f"RUNFLECT  {__version__}", "cyan", enabled=use_color))
    print("Local-first agent execution evidence")
    print()
    state = data["database_state"]
    detail = {
        "missing": "No trace database yet",
        "empty": "Trace database exists; no runs recorded",
        "available": f"{data.get('run_count', 0)} recorded run(s)",
        "error": "Trace database is unreadable or malformed",
    }[state]
    state_color = "green" if state == "available" else "yellow" if state in {"empty", "missing"} else "red"
    print(f"DATA  {paint(detail, state_color, enabled=use_color)}")
    print(f"PATH  {data['database_path']}")
    if data["recent_runs"]:
        print("\nRECENT RUNS")
        rows = [[run["run_id"][:12], run["status"], run["started_at"], run["span_count"], run["name"]]
                for run in data["recent_runs"]]
        print(table(["id", "status", "started", "spans", "name"], rows,
                    widths=(12, 10, 25, 7, max(16, terminal_width() - 68)),
                    no_color=getattr(args, "no_color", False)))
    print("\nCAPABILITIES")
    print("  Observe      list runs and inspect nested traces")
    print("  Protect      validate policies; guard wrapped tool calls")
    print("  Evaluate     run Bench and compare saved baselines")
    print("  Understand   scan local manifests and configuration")
    print("\nNEXT COMMANDS")
    print("  runflect list                         Browse recorded runs")
    print("  runflect bench run --repetitions 1    Run the offline evaluation")
    print("  runflect security run --suite examples/security/core-v1.json")
    if state in {"missing", "empty"}:
        print("\nFIRST TRACE")
        print("  From a source checkout: python examples/quickstart.py")
        print("  Then inspect it with:   runflect list")
    elif state == "error":
        return 1
    links = _project_links()
    print(f"\nUse 'runflect --help' for commands. Project: {links['Homepage']}  Docs: {links['Documentation']}")
    return 0

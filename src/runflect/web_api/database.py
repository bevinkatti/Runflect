"""Read-only SQLite connection and path resolution helpers."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from .. import storage
from ..recorder import default_db_path
from .models import DatabaseBusy, DatabaseUnavailable, UnsupportedDatabase


def _development_repository_root() -> Path | None:
    """Return the source checkout root, without changing installed-package defaults."""
    root = Path(__file__).resolve().parents[3]
    if (root / "pyproject.toml").is_file() and (root / "web" / "package.json").is_file():
        return root
    return None


def _database_path(db_path: str | Path | None) -> Path:
    if db_path is not None:
        return Path(db_path).expanduser()
    configured = os.environ.get("RUNFLECT_DB")
    if configured:
        return Path(configured).expanduser()
    root = _development_repository_root()
    if root is not None:
        return root / ".runflect" / "traces.sqlite3"
    return default_db_path()


def _is_busy_error(error: sqlite3.Error) -> bool:
    message = str(error).lower()
    return "locked" in message or "busy" in message


def _connect_readonly(path: Path) -> sqlite3.Connection:
    try:
        if not path.exists() or not path.is_file():
            raise DatabaseUnavailable
        uri = f"{path.resolve().as_uri()}?mode=ro"
    except OSError:
        raise DatabaseUnavailable from None
    db: sqlite3.Connection | None = None
    try:
        db = sqlite3.connect(uri, uri=True, timeout=2)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only = ON")
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"runs", "spans"}.issubset(tables):
            db.close()
            raise UnsupportedDatabase
        run_columns = {row[1] for row in db.execute("PRAGMA table_info(runs)")}
        span_columns = {row[1] for row in db.execute("PRAGMA table_info(spans)")}
        if not {"run_id", "schema_version", "name", "started_at", "ended_at", "status"}.issubset(run_columns):
            db.close()
            raise UnsupportedDatabase
        if not {"span_id", "run_id", "parent_span_id", "name", "started_at", "ended_at", "duration_ms", "status"}.issubset(span_columns):
            db.close()
            raise UnsupportedDatabase
        maximum = db.execute("SELECT MAX(schema_version) FROM runs").fetchone()[0]
        if maximum is not None and (not isinstance(maximum, int) or maximum > storage.SCHEMA_VERSION):
            db.close()
            raise UnsupportedDatabase
        return db
    except (DatabaseUnavailable, DatabaseBusy, UnsupportedDatabase):
        if db is not None:
            db.close()
        raise
    except sqlite3.OperationalError as error:
        if db is not None:
            db.close()
        if _is_busy_error(error):
            raise DatabaseBusy from None
        raise UnsupportedDatabase from None
    except (sqlite3.Error, OSError):
        if db is not None:
            db.close()
        raise UnsupportedDatabase from None


def _database_state(path: Path) -> str:
    if not path.exists():
        return "missing"
    db = _connect_readonly(path)
    db.close()
    return "ready"

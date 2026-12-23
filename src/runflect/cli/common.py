"""Shared CLI helpers for database checks, redaction, and output formatting."""

from __future__ import annotations

import json
import re
from importlib.metadata import PackageNotFoundError, metadata
from pathlib import Path

from ..recorder import default_db_path
from ..terminal import terminal_width, wrap

_CLI_SECRET_KEY = re.compile(
    r"password|passwd|secret|credential|api[_-]?key|private[_-]?key|access[_-]?token|authorization|cookie|bearer",
    re.I,
)
_CLI_SECRET_VALUE = re.compile(
    r"(?i)\b(?:bearer\s+\S+|(?:api[_-]?key|password|secret|token|credential)\s*[:=]\s*\S+|sk-[a-z0-9_-]{12,}|gh[pousr]_[a-z0-9]{12,})"
)


def _database_exists(path: Path) -> bool:
    try:
        path.stat()
        return True
    except FileNotFoundError:
        return False


def _project_links() -> dict[str, str]:
    """Prefer installed project URL metadata, with real repository URLs as fallback."""
    result: dict[str, str] = {}
    try:
        for entry in metadata("runflect").get_all("Project-URL", []):
            label, separator, url = entry.partition(",")
            if separator:
                label = label.strip().lower()
                if label in {"homepage", "documentation"}:
                    result[label.title()] = url.strip()
    except PackageNotFoundError:
        pass
    repository = "https://github.com/bevinkatti/Runflect"
    return {
        "Homepage": result.get("Homepage", repository),
        "Documentation": result.get("Documentation", repository + "#readme"),
    }


def _safe_cli_value(value, depth: int = 0):
    """Apply key-based redaction again when displaying legacy persisted data."""
    if depth > 12:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {str(key): "[REDACTED]" if _CLI_SECRET_KEY.search(str(key)) else _safe_cli_value(item, depth + 1)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_cli_value(item, depth + 1) for item in value[:100]]
    if isinstance(value, str) and len(value) > 4096:
        value = value[:4096] + "... [TRUNCATED]"
    if isinstance(value, str):
        return _CLI_SECRET_VALUE.sub("[REDACTED]", value)
    return value


def _print_detail(indent: str, label: str, value: str, limit: int = 2048) -> None:
    clipped = value[:limit]
    clipped += "... [TRUNCATED]" if len(value) > limit else ""
    prefix = f"{indent}  {label}: "
    width = max(48, terminal_width() - len(prefix))
    lines = wrap(clipped, width=width).splitlines() or [""]
    print(prefix + lines[0])
    for line in lines[1:]:
        print(f"{indent}    {line}")


def _policy_db_path(path: str | None) -> Path:
    return Path(path).expanduser() if path else default_db_path()


def _emit(value, as_json: bool) -> None:
    if as_json:
        print(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    else:
        if isinstance(value, dict):
            for key, item in value.items():
                label = key.replace("_", " ").capitalize()
                if isinstance(item, (dict, list)):
                    print(f"{label}:")
                    rendered = json.dumps(_safe_cli_value(item), ensure_ascii=False, indent=2, sort_keys=True)
                    print("\n".join(f"  {line}" for line in rendered.splitlines()))
                else:
                    print(f"{label}: {item}")
        else:
            print(json.dumps(_safe_cli_value(value), ensure_ascii=False, indent=2, sort_keys=True))

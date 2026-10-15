"""Small dependency-free helpers for predictable terminal output."""

from __future__ import annotations

import os
import shutil
import sys
import textwrap
from typing import Iterable, TextIO


_COLORS = {
    "cyan": "36",
    "blue": "34",
    "green": "32",
    "yellow": "33",
    "red": "31",
    "muted": "90",
    "bold": "1",
}


def color_enabled(stream: TextIO | None = None, *, no_color: bool = False) -> bool:
    """Enable ANSI only for an interactive terminal that has not disabled it."""
    stream = sys.stdout if stream is None else stream
    if no_color or "NO_COLOR" in os.environ or os.environ.get("TERM", "").lower() == "dumb":
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError):
        return False


def paint(value: object, color: str | None, *, enabled: bool) -> str:
    text = str(value)
    code = _COLORS.get(color or "")
    return f"\x1b[{code}m{text}\x1b[0m" if enabled and code else text


def terminal_width(default: int = 100, *, stream: TextIO = sys.stdout) -> int:
    try:
        return max(48, min(160, shutil.get_terminal_size(fallback=(default, 24)).columns))
    except (OSError, ValueError):
        return default


def _cell(value: object, width: int) -> str:
    text = " ".join(str(value if value is not None else "-").split())
    if len(text) <= width:
        return text.ljust(width)
    if width < 4:
        return text[:width]
    return text[: width - 3] + "..."


def table(
    headers: Iterable[str],
    rows: Iterable[Iterable[object]],
    *,
    widths: Iterable[int] | None = None,
    no_color: bool = False,
) -> str:
    """Render a narrow, ASCII table that remains readable in redirected logs."""
    header_list = list(headers)
    row_list = [list(row) for row in rows]
    if not header_list:
        return ""
    if widths is None:
        available = max(48, terminal_width() - (len(header_list) - 1) * 3)
        weights = [max(1, len(item)) for item in header_list]
        width_list = [max(6, int(available * weight / sum(weights))) for weight in weights]
        width_list[-1] += available - sum(width_list)
    else:
        width_list = list(widths)
    color = color_enabled(no_color=no_color)
    lines = ["  ".join(paint(_cell(label.upper(), width), "cyan", enabled=color) for label, width in zip(header_list, width_list))]
    lines.append("  ".join("-" * width for width in width_list))
    for row in row_list:
        cells = [_cell(value, width) for value, width in zip(row, width_list)]
        lines.append("  ".join(cells))
    return "\n".join(lines)


def wrap(text: str, *, width: int | None = None, indent: str = "") -> str:
    return textwrap.fill(text, width=width or terminal_width(), initial_indent=indent, subsequent_indent=indent)

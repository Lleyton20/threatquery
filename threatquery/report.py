"""Plain-text table formatting for hunt results (stdlib only)."""

from __future__ import annotations

MAX_CELL = 46  # truncate long values (URLs, command lines) in tables


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= MAX_CELL else text[: MAX_CELL - 3] + "..."


def format_table(columns: list[str], rows: list[tuple]) -> str:
    """Render query results as an aligned plain-text table."""
    if not rows:
        return "  (no results)"
    widths = [len(c) for c in columns]
    rendered: list[list[str]] = []
    for row in rows:
        cells = [_cell(v) for v in row]
        rendered.append(cells)
        for i, cell in enumerate(cells):
            widths[i] = max(widths[i], len(cell))
    lines = ["  " + "  ".join(c.ljust(widths[i])
                              for i, c in enumerate(columns))]
    lines.append("  " + "  ".join("-" * w for w in widths))
    for cells in rendered:
        lines.append("  " + "  ".join(cell.ljust(widths[i])
                                       for i, cell in enumerate(cells)))
    return "\n".join(lines)

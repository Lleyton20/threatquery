"""Hunt library loading and execution.

Each hunt is a single .sql file in the hunts/ directory. The leading comment
block carries metadata parsed from lines like:

    -- Hunt: Short title
    -- MITRE ATT&CK: T1071.001 - Application Layer Protocol: Web Protocols
    -- Hypothesis: What the analyst expects to find, and why.

Everything after the comment block is one SQLite statement.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_HUNTS_DIR = Path(__file__).resolve().parent.parent / "hunts"


@dataclass
class Hunt:
    """A single hunting query plus its documentation metadata."""

    name: str                 # file stem, e.g. '01_beaconing'
    title: str
    mitre: str
    hypothesis: str
    sql: str
    columns: list[str] = field(default_factory=list)
    rows: list[tuple] = field(default_factory=list)

    @property
    def hit_count(self) -> int:
        return len(self.rows)


def _parse_hunt_file(path: Path) -> Hunt:
    """Read a .sql hunt file and split metadata comments from the query."""
    title, mitre, hypothesis = path.stem, "", ""
    sql_lines: list[str] = []
    in_hypothesis = False
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("-- Hunt:"):
            title = stripped.removeprefix("-- Hunt:").strip()
            in_hypothesis = False
        elif stripped.startswith("-- MITRE"):
            mitre = stripped.split(":", 1)[1].strip() if ":" in stripped else ""
            in_hypothesis = False
        elif stripped.startswith("-- Hypothesis:"):
            hypothesis = stripped.removeprefix("-- Hypothesis:").strip()
            in_hypothesis = True
        elif stripped.startswith("-- True") or stripped.startswith("-- Benign"):
            in_hypothesis = False
        elif stripped.startswith("--") and in_hypothesis:
            # Continuation line of the hypothesis paragraph.
            hypothesis += " " + stripped.removeprefix("--").strip()
        elif not stripped.startswith("--"):
            sql_lines.append(line)
    return Hunt(name=path.stem, title=title, mitre=mitre,
                hypothesis=hypothesis, sql="\n".join(sql_lines).strip())


def load_hunts(hunts_dir: str | Path = DEFAULT_HUNTS_DIR) -> list[Hunt]:
    """Load all hunts from a directory, in filename order."""
    paths = sorted(Path(hunts_dir).glob("*.sql"))
    if not paths:
        raise FileNotFoundError(f"No .sql hunts found in {hunts_dir}")
    return [_parse_hunt_file(p) for p in paths]


def run_hunts(db_path: str | Path,
              hunts_dir: str | Path = DEFAULT_HUNTS_DIR) -> list[Hunt]:
    """Execute every hunt against the database and attach the results."""
    hunts = load_hunts(hunts_dir)
    conn = sqlite3.connect(db_path)
    try:
        for hunt in hunts:
            cur = conn.execute(hunt.sql)
            hunt.columns = [d[0] for d in cur.description]
            hunt.rows = cur.fetchall()
    finally:
        conn.close()
    return hunts

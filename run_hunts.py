#!/usr/bin/env python3
"""Run every hunt in hunts/ against the telemetry database.

Usage:
    python run_hunts.py [--db data/telemetry.db] [--save results.md]
"""

from __future__ import annotations

import argparse
import textwrap
from pathlib import Path

from threatquery.hunts import run_hunts
from threatquery.report import format_table


def render_report(db_path: str) -> str:
    """Run all hunts and render the full text report."""
    hunts = run_hunts(db_path)
    lines = [f"ThreatQuery hunt results - database: {db_path}", ""]
    for i, hunt in enumerate(hunts, 1):
        lines.append(f"[{i}/{len(hunts)}] {hunt.title}")
        lines.append(f"    MITRE ATT&CK: {hunt.mitre}")
        lines.append(textwrap.fill(f"Hypothesis: {hunt.hypothesis}",
                                   width=96, initial_indent="    ",
                                   subsequent_indent="    "))
        lines.append(format_table(hunt.columns, hunt.rows))
        lines.append(f"  -> {hunt.hit_count} result(s)")
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="data/telemetry.db",
                        help="SQLite database to hunt in")
    parser.add_argument("--save", metavar="FILE",
                        help="also write the report to this file")
    args = parser.parse_args()
    if not Path(args.db).exists():
        raise SystemExit(f"Database not found: {args.db} "
                         "(run generate_data.py first, or just run demo.py)")
    report = render_report(args.db)
    print(report)
    if args.save:
        Path(args.save).write_text(report, encoding="utf-8")
        print(f"Report saved to {args.save}")


if __name__ == "__main__":
    main()

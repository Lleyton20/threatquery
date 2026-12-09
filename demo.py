#!/usr/bin/env python3
"""ThreatQuery demo: generate -> hunt -> report, in one command.

    python demo.py

Builds the synthetic telemetry database (14 days, ~4,000 events, six
planted attacks), runs every hunt in hunts/, and prints a report showing
what each hunt found. No setup beyond Python 3.10+ - everything is stdlib.
"""

from __future__ import annotations

import sqlite3
import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from threatquery.generator import TelemetryGenerator  # noqa: E402
from threatquery.hunts import Hunt, run_hunts  # noqa: E402
from threatquery.report import format_table  # noqa: E402

DB_PATH = Path(__file__).resolve().parent / "data" / "telemetry.db"
WIDTH = 96


def _col(hunt: Hunt, row: tuple, name: str) -> object:
    return row[hunt.columns.index(name)]


# hunt name -> (what was planted, predicate that proves the hunt found it)
EXPECTED: dict[str, tuple[str, object]] = {
    "01_beaconing": (
        "WS-104 beaconing to syncstat.net every ~5 min for 2.5 days",
        lambda h: any(_col(h, r, "domain") == "syncstat.net"
                      and _col(h, r, "host") == "WS-104" for r in h.rows),
    ),
    "02_password_spraying": (
        "203.0.113.77 spraying 14 VPN accounts (1 success: b.kim)",
        lambda h: any(_col(h, r, "src_ip") == "203.0.113.77"
                      for r in h.rows),
    ),
    "03_lateral_movement": (
        "j.okafor authenticating to 9 hosts in ~35 minutes at 02:12",
        lambda h: any(_col(h, r, "user_name") == "j.okafor"
                      for r in h.rows),
    ),
    "04_dns_tunneling": (
        "LAP-201 sending 120 DNS TXT queries with 48-char labels to dnstx.net",
        lambda h: any(_col(h, r, "domain") == "dnstx.net" for r in h.rows),
    ),
    "05_offhours_db_access": (
        "d.osei opening night sessions on DB-PROD-01 (plus 1 lateral-movement hit)",
        lambda h: any(_col(h, r, "user_name") == "d.osei" for r in h.rows),
    ),
    "06_suspicious_parent_process": (
        "winword.exe -> powershell.exe macro drop, w3wp.exe -> cmd.exe web shell",
        lambda h: len(h.rows) >= 2,
    ),
}


def build_report(db_path: Path = DB_PATH) -> str:
    """Generate the dataset, run the hunts, and return the report text."""
    counts = TelemetryGenerator().write_db(db_path)
    conn = sqlite3.connect(db_path)
    try:
        first, last = conn.execute(
            "SELECT MIN(ts), MAX(ts) FROM auth_events").fetchone()
    finally:
        conn.close()

    out: list[str] = []
    out.append("=" * WIDTH)
    out.append("  ThreatQuery - SQL threat hunting over synthetic telemetry")
    out.append("=" * WIDTH)
    out.append("")
    out.append(f"Dataset : {sum(counts.values())} events, {first[:10]} to "
               f"{last[:10]} (14 days)")
    for table, n in counts.items():
        out.append(f"          {table:<16} {n:>6}")
    out.append("          6 attacks are planted in the noise. Hunting...")
    out.append("")

    hunts = run_hunts(db_path)
    found = 0
    for i, hunt in enumerate(hunts, 1):
        planted, check = EXPECTED[hunt.name]
        ok = bool(check(hunt))
        found += ok
        out.append("-" * WIDTH)
        out.append(f"HUNT {i}/{len(hunts)}  {hunt.title}")
        out.append(f"MITRE    {hunt.mitre}")
        out.append(textwrap.fill(planted, width=WIDTH,
                                 initial_indent="Planted: ",
                                 subsequent_indent="         "))
        out.append(format_table(hunt.columns, hunt.rows[:10]))
        if len(hunt.rows) > 10:
            out.append(f"  ... and {len(hunt.rows) - 10} more row(s)")
        verdict = "FOUND" if ok else "NOT FOUND"
        out.append(f"  -> {hunt.hit_count} result(s) - planted attack: "
                   f"{verdict}")
        out.append("")
    out.append("=" * WIDTH)
    out.append(f"  Summary: {found}/{len(hunts)} planted attacks found by "
               "the hunt library.")
    out.append("=" * WIDTH)
    return "\n".join(out)


def main() -> None:
    print(build_report())


if __name__ == "__main__":
    main()

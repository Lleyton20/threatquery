#!/usr/bin/env python3
"""Generate the synthetic telemetry database.

Usage:
    python generate_data.py [--db data/telemetry.db] [--seed 20260105]
"""

from __future__ import annotations

import argparse
from pathlib import Path

from threatquery.generator import TelemetryGenerator


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="data/telemetry.db",
                        help="output SQLite file (default: data/telemetry.db)")
    parser.add_argument("--seed", type=int, default=20260105,
                        help="RNG seed; the dataset is deterministic per seed")
    args = parser.parse_args()

    counts = TelemetryGenerator(seed=args.seed).write_db(args.db)
    total = sum(counts.values())
    print(f"Wrote {Path(args.db)} ({total} events)")
    for table, n in counts.items():
        print(f"  {table:<16} {n:>6}")


if __name__ == "__main__":
    main()

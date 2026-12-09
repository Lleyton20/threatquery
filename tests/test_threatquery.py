"""End-to-end tests: the generator plants attacks, the hunts must find them."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from threatquery import generator as gen
from threatquery.hunts import load_hunts, run_hunts

TABLES = ["auth_events", "process_events", "dns_queries", "http_requests"]


def _count(db_path: Path, sql: str) -> int:
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql).fetchone()[0]
    finally:
        conn.close()


def _hunt(db_path: Path, name: str):
    return next(h for h in run_hunts(db_path) if h.name == name)


def _col(hunt, row, name):
    return row[hunt.columns.index(name)]


# -- generator ---------------------------------------------------------------

def test_generator_populates_every_table(db_path: Path) -> None:
    for table in TABLES:
        assert _count(db_path, f"SELECT COUNT(*) FROM {table}") > 100, table


def test_dataset_spans_fourteen_days(db_path: Path) -> None:
    span = _count(
        db_path,
        "SELECT CAST(JULIANDAY(MAX(ts)) - JULIANDAY(MIN(ts)) AS INTEGER) "
        "FROM auth_events")
    assert span >= 13


def test_benign_noise_dominates(db_path: Path) -> None:
    """Planted attack rows must be a small minority of the dataset."""
    total = sum(_count(db_path, f"SELECT COUNT(*) FROM {t}") for t in TABLES)
    beacon = _count(
        db_path,
        "SELECT COUNT(*) FROM http_requests WHERE domain = 'syncstat.net'")
    assert 0 < beacon < total * 0.25


# -- hunt library --------------------------------------------------------------

def test_at_least_six_hunts_with_metadata() -> None:
    hunts = load_hunts()
    assert len(hunts) >= 6
    for hunt in hunts:
        assert hunt.title and hunt.mitre.startswith("T1"), hunt.name
        assert len(hunt.hypothesis) > 100, hunt.name


def test_every_hunt_executes(db_path: Path) -> None:
    for hunt in run_hunts(db_path):
        assert hunt.columns, hunt.name  # query ran and returned a result set


# -- planted attacks are found ---------------------------------------------------

def test_beaconing_found(db_path: Path) -> None:
    hunt = _hunt(db_path, "01_beaconing")
    assert hunt.rows, "beaconing hunt returned nothing"
    row = hunt.rows[0]
    assert _col(hunt, row, "host") == gen.BEACON_HOST
    assert _col(hunt, row, "domain") == gen.BEACON_DOMAIN
    assert _col(hunt, row, "requests") > 500


def test_password_spraying_found(db_path: Path) -> None:
    hunt = _hunt(db_path, "02_password_spraying")
    assert hunt.rows
    assert all(_col(hunt, r, "src_ip") == gen.SPRAY_SRC_IP for r in hunt.rows)
    best = max(_col(hunt, r, "distinct_users_targeted") for r in hunt.rows)
    assert best >= 12
    # The spray got one valid password - the hunt must surface the success.
    assert any(_col(hunt, r, "successes") >= 1 for r in hunt.rows)


def test_lateral_movement_found(db_path: Path) -> None:
    hunt = _hunt(db_path, "03_lateral_movement")
    assert len(hunt.rows) == 1
    row = hunt.rows[0]
    assert _col(hunt, row, "user_name") == gen.LATERAL_USER
    assert _col(hunt, row, "max_distinct_hosts_in_1h") == 9


def test_dns_tunneling_found(db_path: Path) -> None:
    hunt = _hunt(db_path, "04_dns_tunneling")
    assert len(hunt.rows) == 1
    row = hunt.rows[0]
    assert _col(hunt, row, "host") == gen.TUNNEL_HOST
    assert _col(hunt, row, "domain") == gen.TUNNEL_DOMAIN
    assert _col(hunt, row, "long_label_queries") == 120
    assert _col(hunt, row, "max_first_label_len") == 48


def test_offhours_db_access_found(db_path: Path) -> None:
    hunt = _hunt(db_path, "05_offhours_db_access")
    users = {_col(hunt, r, "user_name") for r in hunt.rows}
    assert gen.OFFHOURS_USER in users
    # No service accounts and no DBA business-hours noise in the results.
    assert not users & {"svc_app", "svc_backup"}
    hours = {int(_col(hunt, r, "ts")[11:13]) for r in hunt.rows}
    assert all(h < 6 or h > 20 for h in hours)


def test_suspicious_parent_process_found(db_path: Path) -> None:
    hunt = _hunt(db_path, "06_suspicious_parent_process")
    pairs = {(_col(hunt, r, "parent_process"), _col(hunt, r, "process"))
             for r in hunt.rows}
    assert ("winword.exe", "powershell.exe") in pairs
    assert ("w3wp.exe", "cmd.exe") in pairs
    assert len(hunt.rows) == 2  # zero benign noise matches this hunt

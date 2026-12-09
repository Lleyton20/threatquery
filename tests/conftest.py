"""Tests share one generated dataset (deterministic seed) in a temp dir."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threatquery.generator import TelemetryGenerator  # noqa: E402


@pytest.fixture(scope="session")
def db_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("telemetry") / "telemetry.db"
    TelemetryGenerator().write_db(path)
    return path

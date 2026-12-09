"""ThreatQuery: SQL-based security telemetry threat hunting.

Generates a synthetic telemetry dataset (SQLite) with realistic benign
activity and several planted attack patterns, then hunts for those patterns
with a library of documented SQL queries mapped to MITRE ATT&CK.
"""

__version__ = "1.0.0"

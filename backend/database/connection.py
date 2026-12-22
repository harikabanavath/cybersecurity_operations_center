"""SQLite connection and schema initialization."""

import sqlite3
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY,
    source_ip TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    resource TEXT NOT NULL,
    authentication_status TEXT NOT NULL,
    request_frequency INTEGER NOT NULL,
    geographic_region TEXT NOT NULL,
    device_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    metadata TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS detections (
    detection_id TEXT PRIMARY KEY, rule_name TEXT NOT NULL, event_ids TEXT NOT NULL,
    severity TEXT NOT NULL, detection_timestamp TEXT NOT NULL, explanation TEXT NOT NULL,
    evidence TEXT NOT NULL, anomaly_score REAL, risk_score REAL NOT NULL, reasons TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS model_metadata (
    model_name TEXT PRIMARY KEY, trained_at TEXT NOT NULL, sample_count INTEGER NOT NULL,
    threshold REAL NOT NULL, feature_names TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS investigations (
    incident_id TEXT PRIMARY KEY, alert TEXT NOT NULL, report TEXT NOT NULL,
    status TEXT NOT NULL, created_at TEXT NOT NULL
);
"""


def get_connection(database_path: Path) -> sqlite3.Connection:
    database_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database(database_path: Path) -> None:
    with get_connection(database_path) as connection:
        connection.executescript(SCHEMA)

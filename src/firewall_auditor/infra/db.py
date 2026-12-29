"""SQLite connection and schema for the demo deployment.

The production-style PostgreSQL schema lives in ``sql/schema.sql``; this
SQLite schema mirrors it so the project runs anywhere with no installs.
"""

from __future__ import annotations

import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    position INTEGER NOT NULL,
    direction TEXT NOT NULL,
    action TEXT NOT NULL,
    protocol TEXT NOT NULL,
    source_cidr TEXT NOT NULL,
    dest_cidr TEXT NOT NULL,
    port_start INTEGER,
    port_end INTEGER,
    logging INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    owner TEXT NOT NULL DEFAULT '',
    justification TEXT NOT NULL DEFAULT '',
    expiry_date TEXT,
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_hit_days_ago INTEGER
);
CREATE TABLE IF NOT EXISTS audit_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_at TEXT NOT NULL,
    rule_count INTEGER NOT NULL,
    finding_count INTEGER NOT NULL,
    posture_score INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES audit_runs(id),
    rule_id INTEGER,
    rule_name TEXT NOT NULL DEFAULT '',
    related_rule_id INTEGER,
    related_rule_name TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    risk_score INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS change_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    change_type TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    target_rule_id INTEGER,
    payload TEXT NOT NULL DEFAULT '{}',
    proposed_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'proposed',
    decided_by TEXT NOT NULL DEFAULT '',
    decision_reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    source_format TEXT NOT NULL,
    imported INTEGER NOT NULL,
    quarantined INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    import_id INTEGER REFERENCES imports(id),
    row_number INTEGER NOT NULL,
    reason TEXT NOT NULL,
    raw TEXT NOT NULL
);
"""


def connect(db_path: str = ":memory:") -> sqlite3.Connection:
    """Open a SQLite database (file path or ``:memory:``) with row access."""
    connection = sqlite3.connect(db_path, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_schema(connection: sqlite3.Connection) -> None:
    connection.executescript(SCHEMA)
    connection.commit()

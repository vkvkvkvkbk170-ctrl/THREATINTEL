"""Schema versioning. Each migration is applied once, in order, and recorded in schema_version."""
import sqlite3
from datetime import datetime, timezone

from .models import SCHEMA_V1

DEFAULT_PROVIDERS = [
    ("virustotal", "VirusTotal API"),
    ("clamav", "ClamAV"),
    ("yara", "YARA rules"),
]
DEFAULT_SETTINGS = [("app_version", "1.0.0")]

# (version, sql). Add new entries at the end; never edit an applied one.
# v2 adds the 'email' scan type. SQLite cannot change a CHECK rule in place, so the scans table is rebuilt (existing rows are kept).
SCHEMA_V2 = """
PRAGMA foreign_keys = OFF;
CREATE TABLE scans_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type TEXT NOT NULL CHECK (scan_type IN ('file','application','url','hash','email')),
    subject TEXT NOT NULL,
    sha256 TEXT,
    classification TEXT NOT NULL CHECK (classification IN ('MALICIOUS','SUSPICIOUS','CLEAN','UNKNOWN','ERROR')),
    detection_count INTEGER NOT NULL DEFAULT 0,
    engine_total INTEGER NOT NULL DEFAULT 0,
    scan_engine TEXT NOT NULL DEFAULT '',
    analysis_status TEXT NOT NULL DEFAULT 'COMPLETED' CHECK (analysis_status IN ('COMPLETED','PARTIAL','FAILED','BLOCKED')),
    summary TEXT,
    result_json TEXT,
    created_at TEXT NOT NULL
);
INSERT INTO scans_new SELECT id, scan_type, subject, sha256, classification, detection_count, engine_total, scan_engine,
    analysis_status, summary, result_json, created_at FROM scans;
DROP TABLE scans;
ALTER TABLE scans_new RENAME TO scans;
CREATE INDEX IF NOT EXISTS idx_scans_type ON scans(scan_type);
CREATE INDEX IF NOT EXISTS idx_scans_class ON scans(classification);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at);
CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(sha256);
PRAGMA foreign_keys = ON;
"""

SCHEMA_V3 = "DELETE FROM api_integrations WHERE provider='safe_browsing';"
MIGRATIONS = [(1, SCHEMA_V1), (2, SCHEMA_V2), (3, SCHEMA_V3)]
LATEST = MIGRATIONS[-1][0]


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def current_version(conn):
    try:
        row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version").fetchone()
        return int(row[0])
    except sqlite3.OperationalError:
        return 0


def run_migrations(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
    have = current_version(conn)
    for version, sql in MIGRATIONS:
        if version > have:
            conn.executescript(sql)
            conn.execute("INSERT INTO schema_version(version, applied_at) VALUES(?, ?)", (version, _now()))
    now = _now()
    for slug, name in DEFAULT_PROVIDERS:
        conn.execute("INSERT OR IGNORE INTO api_integrations(provider, display_name, updated_at) VALUES(?,?,?)", (slug, name, now))
    for key, value in DEFAULT_SETTINGS:
        conn.execute("INSERT OR IGNORE INTO application_settings(setting_key, setting_value, updated_at) VALUES(?,?,?)", (key, value, now))
    conn.commit()

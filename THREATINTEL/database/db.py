"""SQLite connection handling. One connection per request, closed automatically."""
import sqlite3
from pathlib import Path

from flask import g, has_app_context, current_app

from .migrations import LATEST, current_version, run_migrations


def connect(path):
    conn = sqlite3.connect(str(path), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(app):
    path = Path(app.config["DATABASE_PATH"])
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    try:
        run_migrations(conn)
    finally:
        conn.close()


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None) if has_app_context() else None
    if conn is not None:
        conn.close()


def database_status(app):
    """Real status shown on the Settings and Diagnostics pages."""
    path = Path(app.config["DATABASE_PATH"])
    info = {"path": str(path), "ok": False, "size_kb": 0, "schema_version": None, "latest_version": LATEST, "scans": 0, "error": ""}
    try:
        conn = connect(path)
        try:
            info["schema_version"] = current_version(conn)
            info["scans"] = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            info["ok"] = conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        finally:
            conn.close()
        info["size_kb"] = round(path.stat().st_size / 1024, 1)
    except (sqlite3.Error, OSError) as exc:
        info["error"] = str(exc)
    return info

"""Sidebar modules and the live System Diagnostics checks. Every row is a real check of this computer."""
import importlib.metadata as metadata
import importlib.util
import sys

from flask import current_app

from database import db as database
from integrations import clamav, malwarebazaar, metadefender, urlhaus, virustotal, yara_engine

MODULES = [
    {"slug": "dashboard", "title": "Dashboard", "path": "/"},
    {"slug": "file-scanner", "title": "File Scanner", "path": "/file-scanner"},
    {"slug": "application-scanner", "title": "Application Scanner", "path": "/application-scanner"},
    {"slug": "url-scanner", "title": "URL Scanner", "path": "/url-scanner"},
    {"slug": "hash-scanner", "title": "Hash Scanner", "path": "/hash-scanner"},
    {"slug": "email-analyzer", "title": "Email Analyzer", "path": "/email-analyzer"},
    {"slug": "threat-intelligence", "title": "Threat Intelligence", "path": "/threat-intelligence"},
    {"slug": "history", "title": "Scan History", "path": "/history"},
    {"slug": "reports", "title": "Reports", "path": "/reports"},
    {"slug": "settings", "title": "Settings", "path": "/settings"},
    {"slug": "diagnostics", "title": "System Diagnostics", "path": "/diagnostics"},
    {"title": "Device Scanner", "path": "/device-scanner"},
]

REQUIRED_LIBS = [  # (pip name, import name, what it is used for)
    ("Flask", "flask", "Runs the website"),
    ("Werkzeug", "werkzeug", "Safe filenames and uploads"),
    ("requests", "requests", "Calls VirusTotal and other services"),
    ("python-dotenv", "dotenv", "Reads the .env file"),
    ("reportlab", "reportlab", "Creates PDF reports"),
]
OPTIONAL_LIBS = [("yara-python", "yara", "YARA rules (optional)")]
REQUIRED_FOLDERS = ["data", "uploads", "reports", "scanner", "integrations", "database", "security", "utils", "templates", "static", "tests"]


def run_checks():
    cfg = current_app.config
    base = cfg["BASE_DIR"]
    checks = []

    def add(group, name, status, label, detail=""):
        checks.append({"group": group, "name": name, "status": status, "label": label, "detail": detail})

    v = sys.version_info
    add("Python", "Python version", "ok" if v >= (3, 10) else "fail", "OK" if v >= (3, 10) else "TOO_OLD",
        f"{v.major}.{v.minor}.{v.micro} (3.10 or newer needed)")
    in_venv = sys.prefix != sys.base_prefix
    add("Python", "Virtual environment", "ok" if in_venv else "warn", "ACTIVE" if in_venv else "NOT_ACTIVE",
        "Running inside the project .venv" if in_venv else "Start the site with run.py (OPEN_IN_VSCODE does this for you)")

    for pip_name, module, purpose in REQUIRED_LIBS:
        try:
            version = metadata.version(pip_name)
            ok = importlib.util.find_spec(module) is not None
        except metadata.PackageNotFoundError:
            version, ok = None, False
        if ok:
            add("Required libraries", pip_name, "ok", "INSTALLED", f"{version} - {purpose}")
        else:
            add("Required libraries", pip_name, "fail", "MISSING", f"{purpose}. Run python run.py again to install it.")
    for pip_name, module, purpose in OPTIONAL_LIBS:
        found = importlib.util.find_spec(module) is not None
        add("Optional libraries", pip_name, "ok" if found else "info", "INSTALLED" if found else "NOT_INSTALLED", purpose)

    for folder in REQUIRED_FOLDERS:
        exists = (base / folder).is_dir()
        add("Project folders", folder + "/", "ok" if exists else "fail", "FOUND" if exists else "MISSING", "")
    for label, key in (("Uploads folder is writable", "UPLOAD_DIR"), ("Reports folder is writable", "REPORT_DIR")):
        try:
            probe = cfg[key] / ".write_test"
            probe.write_text("x")
            probe.unlink()
            add("Project folders", label, "ok", "OK", "")
        except OSError as exc:
            add("Project folders", label, "fail", "NOT_WRITABLE", str(exc)[:80])

    env_exists = (base / ".env").is_file()
    add("Configuration", ".env file", "ok" if env_exists else "fail", "FOUND" if env_exists else "MISSING", "Created by run.py on first start")
    strong = len(cfg.get("SECRET_KEY", "")) >= 32 and not cfg.get("_EPHEMERAL_SECRET")
    add("Configuration", "SECRET_KEY", "ok" if strong else "warn", "STRONG" if strong else "WEAK_OR_MISSING",
        "A strong key is set" if strong else "Run python run.py to generate one")
    chart = (base / "static" / "vendor" / "chart.umd.js").is_file()
    add("Configuration", "Chart.js (dashboard charts)", "ok" if chart else "info", "FOUND" if chart else "NOT_DOWNLOADED",
        "Charts use Chart.js" if chart else "Run python run.py with internet access to download it. Simple bar charts are used meanwhile.")

    db = database.database_status(current_app)
    add("Database", "SQLite file", "ok" if db["ok"] else "fail", "OK" if db["ok"] else "ERROR", db["error"] or f"{db['size_kb']} KB, {db['scans']} scan(s)")
    current = db["schema_version"] == db["latest_version"]
    add("Database", "Schema version", "ok" if current else "fail", "CURRENT" if current else "OUTDATED", f"{db['schema_version']} of {db['latest_version']}")

    for st in (virustotal.status(), metadefender.status(), malwarebazaar.status(), urlhaus.status(), clamav.status(), yara_engine.status()):
        configured = st["configured"]
        add("Detection engines", st["name"], "ok" if configured else "info", st["state"], st["detail"])
    return checks


def summarize(checks):
    return {k: sum(c["status"] == k for c in checks) for k in ("ok", "fail", "warn", "info")}


def integration_overview(db_rows):
    """One row per engine for the Threat Intelligence and Settings pages. Never includes secrets."""
    rows = []
    for st in (virustotal.status(), metadefender.status(), malwarebazaar.status(), urlhaus.status(), clamav.status(), yara_engine.status()):
        rec = db_rows.get(st["slug"], {})
        rows.append({**st, "connection": rec.get("connection_status") or "NOT_CHECKED", "last_check": rec.get("last_check_at"),
                     "last_success": rec.get("last_success_at"), "last_error": rec.get("last_error") or ""})
    return rows

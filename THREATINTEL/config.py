"""THREATINTEL configuration.

Every setting is read from the .env file (or the environment).
API keys are only ever read here, on the server. They are never sent to the browser.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _int(name, default):
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def _bool(name, default="0"):
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


class Config:
    APP_NAME = "THREATINTEL"
    APP_VERSION = "1.0.0"

    BASE_DIR = BASE_DIR
    DATA_DIR = BASE_DIR / "data"
    UPLOAD_DIR = BASE_DIR / "uploads"
    REPORT_DIR = BASE_DIR / "reports"
    DATABASE_PATH = str(BASE_DIR / "data" / "threatintel.db")

    SECRET_KEY = os.getenv("SECRET_KEY", "").strip()
    HOST = "127.0.0.1"          # only this computer can open the site
    PORT = _int("PORT", 5000)

    # Integrations (values are never displayed anywhere)
    VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
    VT_RATE_PER_MIN = _int("VT_RATE_PER_MIN", 4)          # free VirusTotal keys allow 4 per minute
    SAFE_BROWSING_API_KEY = os.getenv("SAFE_BROWSING_API_KEY", "").strip()
    CLAMAV_HOST = os.getenv("CLAMAV_HOST", "").strip()      # clamd network daemon
    CLAMAV_PORT = _int("CLAMAV_PORT", 3310)
    CLAMAV_PATH = os.getenv("CLAMAV_PATH", "").strip()      # or the full path to clamscan(.exe)
    YARA_RULES_PATH = os.getenv("YARA_RULES_PATH", "").strip()

    # Limits
    MAX_UPLOAD_MB = _int("MAX_UPLOAD_MB", 32)
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024
    SCAN_TIMEOUT = _int("SCAN_TIMEOUT", 30)
    FILE_RETENTION_HOURS = _int("FILE_RETENTION_HOURS", 1)
    KEEP_UPLOADS = _bool("KEEP_UPLOADS", "0")               # uploads are deleted after scanning unless this is 1
    MAX_REDIRECTS = 5
    MALICIOUS_THRESHOLD = _int("MALICIOUS_THRESHOLD", 3)    # VirusTotal engines that must flag an object as malicious
    RATE_LIMIT_SCAN = os.getenv("RATE_LIMIT_SCAN", "20 per minute")
    RATE_LIMIT_DEFAULT = os.getenv("RATE_LIMIT_DEFAULT", "300 per minute")

    WTF_CSRF_ENABLED = True
    RATELIMIT_ENABLED = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    FILE_EXTENSIONS = ("exe", "dll", "msi", "pdf", "doc", "docx", "xls", "xlsx", "zip", "rar",
                       "apk", "jar", "js", "py", "ps1", "bat", "txt")
    APP_EXTENSIONS = ("exe", "dll", "msi", "sys", "apk", "jar")

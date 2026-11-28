"""Shared scanner plumbing: upload handling, engine execution, building the result dictionary."""
import time
from pathlib import Path

from flask import current_app

from database import models
from integrations import clamav, safe_browsing, virustotal, yara_engine
from scanner.classification import DISCLAIMER, analysis_status, classify, detection_counts


def cleanup(path):
    if path and not current_app.config.get("KEEP_UPLOADS"):
        try:
            Path(path).unlink(missing_ok=True)
        except OSError:
            pass


def purge_old_uploads():
    """Deletes leftovers from crashed scans (older than FILE_RETENTION_HOURS)."""
    cfg = current_app.config
    folder = Path(cfg["UPLOAD_DIR"])
    if not folder.is_dir() or cfg.get("KEEP_UPLOADS"):
        return 0
    cutoff = time.time() - max(1, int(cfg.get("FILE_RETENTION_HOURS", 1))) * 3600
    removed = 0
    for p in folder.glob("*.upload"):
        try:
            if p.stat().st_mtime < cutoff:
                p.unlink()
                removed += 1
        except OSError:
            pass
    return removed


def file_engines(path, sha256, use_yara=True):
    """Hash lookup at VirusTotal plus ClamAV (and YARA). Statuses are reported honestly."""
    engines = [virustotal.lookup_hash(sha256), clamav.scan_file(path)]
    if use_yara:
        engines.append(yara_engine.scan_file(path))
    return engines


def url_engines(url):
    return [virustotal.lookup_url(url), safe_browsing.lookup_url(url)]


def new_result(scan_type, subject, sha256=None):
    return {"scan_type": scan_type, "subject": subject, "sha256": sha256,
            "timestamp": models.now(), "sections": [], "warnings": [], "indicators": [], "engines": []}


def finish(result, engines, indicators, extra_summary=""):
    """Adds classification, counts, status and summary to a result dictionary."""
    threshold = current_app.config.get("MALICIOUS_THRESHOLD", 3)
    result["engines"] = engines
    result["indicators"] = sorted(indicators, key=lambda i: -{"high": 3, "medium": 2, "low": 1, "info": 0}[i["severity"]])
    classification, why = classify(engines, indicators, threshold)
    detections, answered = detection_counts(engines)
    result.update(classification=classification, detection_count=detections, engine_total=answered,
                  analysis_status=analysis_status(engines), limitations=DISCLAIMER,
                  engines_used=[e["engine"] for e in engines if e["status"] == "OK"])
    vt = next((e for e in engines if e["engine"].startswith("VirusTotal") and e["status"] == "OK"), None)
    result["detections"] = vt.get("detections", []) if vt else []
    result["summary"] = (why + (" " + extra_summary if extra_summary else "")).strip()
    for e in engines:
        if e["status"] in ("API_ERROR", "TIMEOUT", "RATE_LIMITED"):
            result["warnings"].append(f"{e['engine']}: {e['detail']}")
        elif e["status"] == "NOT_CONFIGURED":
            result["warnings"].append(f"{e['engine']} is NOT_CONFIGURED, so it did not check this item.")
    return result

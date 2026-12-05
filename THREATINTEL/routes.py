"""All pages and API endpoints."""
import csv
from pathlib import Path
import io
import json
import logging

from flask import Blueprint, Response, current_app, jsonify, render_template, request, send_file

from database import db as database
from database import models
from integrations import clamav, malwarebazaar, metadefender, record_status, urlhaus, virustotal, yara_engine
from scanner.application_scanner import scan_application
from scanner.email_scanner import scan_email
from scanner.file_scanner import scan_file
from scanner.hash_scanner import scan_hash
from scanner.url_scanner import scan_url
from security.extensions import limiter
from security.validation import ValidationError, check_upload, save_upload
from scanner.common import cleanup
from utils.diagnostics import integration_overview, run_checks, summarize
from utils.report_generator import build_pdf, report_id

bp = Blueprint("main", __name__)
log = logging.getLogger("threatintel")
ENGINES = {"virustotal": virustotal, "metadefender": metadefender, "malwarebazaar": malwarebazaar, "urlhaus": urlhaus, "clamav": clamav, "yara": yara_engine}


def scan_limit():
    return current_app.config.get("RATE_LIMIT_SCAN", "20 per minute")


def _error(message, code):
    return jsonify({"error": message}), code


# ------------------------------------------------------------------ pages
@bp.route("/")
def dashboard():
    chart_js = (Path(current_app.root_path) / "static" / "vendor" / "chart.umd.js").is_file()
    return render_template("dashboard.html", stats=models.stats(), summary=summarize(run_checks()), chart_js=chart_js)


@bp.route("/file-scanner")
def file_scanner_page():
    cfg = current_app.config
    return render_template("file_scanner.html", extensions=cfg["FILE_EXTENSIONS"], max_mb=cfg["MAX_UPLOAD_MB"])


@bp.route("/application-scanner")
def application_scanner_page():
    cfg = current_app.config
    return render_template("application_scanner.html", extensions=cfg["APP_EXTENSIONS"], max_mb=cfg["MAX_UPLOAD_MB"])


@bp.route("/url-scanner")
def url_scanner_page():
    return render_template("url_scanner.html")


@bp.route("/hash-scanner")
def hash_scanner_page():
    return render_template("hash_scanner.html", vt_configured=bool(current_app.config.get("VT_API_KEY")))


@bp.route("/email-analyzer")
def email_analyzer_page():
    return render_template("email_analyzer.html")


@bp.route("/threat-intelligence")
def threat_intelligence_page():
    return render_template("threat_intelligence.html", integrations=integration_overview(models.integration_rows()))


@bp.route("/history")
def history_page():
    return render_template("history.html")


@bp.route("/reports")
def reports_page():
    rows, total = models.list_history(per_page=100)
    return render_template("reports.html", rows=rows, total=total, report_id=report_id)


@bp.route("/settings")
def settings_page():
    cfg = current_app.config
    values = [("Application version", cfg["APP_VERSION"]), ("Maximum upload size", f"{cfg['MAX_UPLOAD_MB']} MB (MAX_UPLOAD_MB)"),
              ("File retention period", ("Uploads are kept (KEEP_UPLOADS=1)" if cfg.get("KEEP_UPLOADS")
                                          else f"Deleted right after each scan; leftovers older than {cfg['FILE_RETENTION_HOURS']} h are purged (FILE_RETENTION_HOURS)")),
              ("Scan timeout", f"{cfg['SCAN_TIMEOUT']} seconds (SCAN_TIMEOUT)"), ("Malicious threshold", f"{cfg['MALICIOUS_THRESHOLD']} VirusTotal engines (MALICIOUS_THRESHOLD)"),
              ("Scan rate limit", f"{cfg['RATE_LIMIT_SCAN']} (RATE_LIMIT_SCAN)"), ("Website address", f"http://{cfg['HOST']}:{cfg['PORT']} (only this computer)")]
    return render_template("settings.html", values=values, integrations=integration_overview(models.integration_rows()),
                           db=database.database_status(current_app), settings=models.get_settings())


@bp.route("/diagnostics")
def diagnostics_page():
    checks = run_checks()
    groups = {}
    for c in checks:
        groups.setdefault(c["group"], []).append(c)
    return render_template("diagnostics.html", groups=groups, summary=summarize(checks))


# ------------------------------------------------------------------ scan API
def _finish_scan(scan_type, subject, fn):
    """Runs a scan, stores it, returns JSON. A crash is stored as a FAILED scan so the dashboard stays honest."""
    try:
        result = fn()
    except ValidationError as exc:
        return _error(str(exc), 400)
    except Exception:
        log.exception("Scan failed")
        models.save_scan({"scan_type": scan_type, "subject": subject, "classification": "ERROR", "analysis_status": "FAILED",
                          "summary": "The scan could not be completed because of an internal error.", "engines": [], "sections": []})
        return _error("The scan could not be completed. The details were written to the terminal window.", 500)
    models.save_scan(result)
    return jsonify(result)


def _upload_scan(allowed_key, scanner, scan_type):
    cfg = current_app.config
    try:
        name, ext, _size = check_upload(request.files.get("file"), cfg[allowed_key], cfg["MAX_CONTENT_LENGTH"])
    except ValidationError as exc:
        return _error(str(exc), 400)
    path = save_upload(request.files["file"], cfg["UPLOAD_DIR"])
    try:
        return _finish_scan(scan_type, name, lambda: scanner(path, name, ext))
    finally:
        cleanup(path)


@bp.route("/api/scan/file", methods=["POST"])
@limiter.limit(scan_limit)
def api_scan_file():
    return _upload_scan("FILE_EXTENSIONS", scan_file, "file")


@bp.route("/api/scan/application", methods=["POST"])
@limiter.limit(scan_limit)
def api_scan_application():
    return _upload_scan("APP_EXTENSIONS", scan_application, "application")


@bp.route("/api/scan/url", methods=["POST"])
@limiter.limit(scan_limit)
def api_scan_url():
    raw = (request.get_json(silent=True) or {}).get("url", "")
    return _finish_scan("url", str(raw)[:300], lambda: scan_url(raw))


@bp.route("/api/scan/hash", methods=["POST"])
@limiter.limit(scan_limit)
def api_scan_hash():
    raw = (request.get_json(silent=True) or {}).get("hash", "")
    return _finish_scan("hash", str(raw)[:200], lambda: scan_hash(raw))


@bp.route("/api/scan/email", methods=["POST"])
@limiter.limit(scan_limit)
def api_scan_email():
    raw = (request.get_json(silent=True) or {}).get("email", "")
    subject = " ".join(str(raw).split())[:120] or "Pasted email"
    return _finish_scan("email", subject, lambda: scan_email(raw))


# ------------------------------------------------------------------ data API
@bp.route("/api/dashboard/stats")
def api_stats():
    return jsonify(models.stats())


def _filters():
    return {"q": (request.args.get("q") or "").strip()[:100], "scan_type": request.args.get("type", ""),
            "classification": request.args.get("classification", ""), "sort": request.args.get("sort", "date"),
            "direction": "asc" if request.args.get("dir") == "asc" else "desc"}


@bp.route("/api/history")
def api_history():
    try:
        page = int(request.args.get("page", 1))
        per = int(request.args.get("per_page", 25))
    except ValueError:
        return _error("Page numbers must be integers.", 400)
    rows, total = models.list_history(page=page, per_page=per, **_filters())
    per = max(1, min(per, 200))
    return jsonify({"rows": rows, "total": total, "page": max(1, page), "pages": max(1, -(-total // per))})


@bp.route("/api/scan/<int:scan_id>")
def api_scan_detail(scan_id):
    scan = models.get_scan(scan_id)
    return jsonify(scan) if scan else _error("That scan does not exist.", 404)


@bp.route("/api/scan/<int:scan_id>", methods=["DELETE"])
def api_scan_delete(scan_id):
    return jsonify({"deleted": True, "scan_id": scan_id}) if models.delete_scan(scan_id) else _error("That scan does not exist.", 404)


@bp.route("/api/history", methods=["DELETE"])
@limiter.limit("5 per minute")
def api_history_clear():
    return jsonify({"deleted": models.delete_all_scans()})


def _safe_cell(value):
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text      # blocks spreadsheet formula injection


@bp.route("/api/history/export")
def api_history_export():
    rows = models.export_rows(**_filters())
    if request.args.get("format") == "json":
        return Response(json.dumps(rows, indent=2), mimetype="application/json", headers={"Content-Disposition": "attachment; filename=threatintel-history.json"})
    fields = ["id", "scan_type", "subject", "sha256", "classification", "detection_count", "engine_total", "scan_engine", "analysis_status", "created_at"]
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(fields)
    for r in rows:
        writer.writerow([_safe_cell(r[f]) for f in fields])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=threatintel-history.csv"})


@bp.route("/api/report/<int:scan_id>")
def api_report(scan_id):
    scan = models.get_scan(scan_id)
    if not scan:
        return _error("That scan does not exist.", 404)
    return send_file(build_pdf(scan), mimetype="application/pdf", as_attachment=True,
                     download_name=f"{report_id(scan_id, scan.get('timestamp'))}.pdf")


@bp.route("/api/integrations")
def api_integrations():
    return jsonify(integration_overview(models.integration_rows()))


@bp.route("/api/integrations/<slug>/test", methods=["POST"])
@limiter.limit("10 per minute")
def api_integration_test(slug):
    module = ENGINES.get(slug)
    if not module:
        return _error("Unknown engine.", 404)
    status, detail = module.test_connection()
    record_status(slug, status, detail)
    row = next(r for r in integration_overview(models.integration_rows()) if r["slug"] == slug)
    return jsonify({"slug": slug, "status": status, "detail": detail, "integration": row})


# ------------------------------------------------------------------ Device Scanner
from scanner import device_scanner as ds  # noqa: E402


@bp.route("/device-scanner")
def device_scanner_page():
    return render_template("device_scanner.html", presets=ds.preset_list())


@bp.route("/api/device/start", methods=["POST"])
@limiter.limit(scan_limit)
def api_device_start():
    data = request.get_json(silent=True) or {}
    try:
        job_id = ds.start_job(current_app._get_current_object(), str(data.get("kind", "")), str(data.get("preset", ""))[:30], str(data.get("path", ""))[:300])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"job": job_id})


@bp.route("/api/device/job/<jid>")
def api_device_job(jid):
    job = ds.get_job(jid)
    return (jsonify(job), 200) if job else (jsonify({"error": "Scan not found."}), 404)


@bp.route("/api/device/quarantine", methods=["POST"])
def api_device_quarantine():
    data = request.get_json(silent=True) or {}
    try:
        dest = ds.quarantine(str(data.get("job", "")), int(data.get("id", 0)))
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400
    except OSError as exc:
        return jsonify({"error": f"Could not move the file ({exc.__class__.__name__})."}), 500
    return jsonify({"moved_to": dest})

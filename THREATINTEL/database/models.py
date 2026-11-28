"""Tables and queries. Every query is parameterised. Nothing here invents data."""
import json
from datetime import datetime, timezone


def get_db():
    from .db import get_db as _g  # lazy: avoids a circular import
    return _g()


SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type TEXT NOT NULL CHECK (scan_type IN ('file','application','url','hash')),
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
CREATE INDEX IF NOT EXISTS idx_scans_type ON scans(scan_type);
CREATE INDEX IF NOT EXISTS idx_scans_class ON scans(classification);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at);
CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(sha256);

CREATE TABLE IF NOT EXISTS file_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL, file_size INTEGER, detected_type TEXT, extension TEXT,
    md5 TEXT, sha1 TEXT, sha256 TEXT, entropy REAL, metadata_json TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS application_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL, platform TEXT, file_size INTEGER, sha256 TEXT, architecture TEXT,
    package_name TEXT, version_name TEXT, permissions_json TEXT, imports_json TEXT,
    signature_info TEXT, indicators_json TEXT, limitations_json TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS url_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    submitted_url TEXT NOT NULL, domain TEXT, protocol TEXT, resolved_ips TEXT, ssl_status TEXT,
    dns_json TEXT, redirects_json TEXT, indicators_json TEXT, domain_age TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hash_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    submitted_hash TEXT NOT NULL, algorithm TEXT, is_valid INTEGER NOT NULL DEFAULT 0,
    detection_count INTEGER, engine_total INTEGER, malware_names_json TEXT, threat_category TEXT,
    last_analysis_date TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS threat_detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    engine_name TEXT NOT NULL, status TEXT NOT NULL, verdict TEXT, detail TEXT, checked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_det_scan ON threat_detections(scan_id);
CREATE TABLE IF NOT EXISTS api_integrations (
    provider TEXT PRIMARY KEY, display_name TEXT NOT NULL,
    connection_status TEXT NOT NULL DEFAULT 'NOT_CHECKED',
    last_check_at TEXT, last_success_at TEXT, last_error TEXT, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS application_settings (
    setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL, updated_at TEXT NOT NULL
);
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _j(value):
    return json.dumps(value, default=str)


def save_scan(result):
    """Stores a finished scan (summary row, detail row, engine rows). Returns the new scan id."""
    db = get_db()
    detail = result.pop("_db", {}) or {}
    ts = result.get("timestamp") or now()
    cur = db.execute(
        "INSERT INTO scans(scan_type, subject, sha256, classification, detection_count, engine_total, scan_engine,"
        " analysis_status, summary, result_json, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (result["scan_type"], str(result["subject"])[:500], result.get("sha256"), result["classification"],
         int(result.get("detection_count", 0)), int(result.get("engine_total", 0)), ", ".join(result.get("engines_used", [])) or "static analysis",
         result["analysis_status"], result.get("summary", ""), None, ts))
    scan_id = cur.lastrowid
    result["scan_id"] = scan_id
    db.execute("UPDATE scans SET result_json=? WHERE id=?", (_j(result), scan_id))
    t = result["scan_type"]
    if t == "file" and "file_analysis" in detail:
        d = detail["file_analysis"]
        db.execute("INSERT INTO file_analysis(scan_id,file_name,file_size,detected_type,extension,md5,sha1,sha256,entropy,metadata_json,created_at)"
                   " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                   (scan_id, d["file_name"], d["file_size"], d["detected_type"], d["extension"], d["md5"], d["sha1"], d["sha256"],
                    d.get("entropy"), _j(d.get("metadata", {})), ts))
    elif t == "application" and "application_analysis" in detail:
        d = detail["application_analysis"]
        db.execute("INSERT INTO application_analysis(scan_id,file_name,platform,file_size,sha256,architecture,package_name,version_name,"
                   "permissions_json,imports_json,signature_info,indicators_json,limitations_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (scan_id, d["file_name"], d["platform"], d["file_size"], d["sha256"], d.get("architecture"), d.get("package_name"),
                    d.get("version_name"), _j(d.get("permissions", [])), _j(d.get("imports", [])), d.get("signature_info"),
                    _j(result.get("indicators", [])), _j(result.get("limitations_list", [])), ts))
    elif t == "url" and "url_analysis" in detail:
        d = detail["url_analysis"]
        db.execute("INSERT INTO url_analysis(scan_id,submitted_url,domain,protocol,resolved_ips,ssl_status,dns_json,redirects_json,indicators_json,domain_age,created_at)"
                   " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                   (scan_id, d["submitted_url"], d.get("domain"), d.get("protocol"), ", ".join(d.get("ips", [])), d.get("ssl_status"),
                    _j(d.get("dns", [])), _j(d.get("redirects", [])), _j(result.get("indicators", [])), d.get("domain_age"), ts))
    elif t == "hash" and "hash_analysis" in detail:
        d = detail["hash_analysis"]
        db.execute("INSERT INTO hash_analysis(scan_id,submitted_hash,algorithm,is_valid,detection_count,engine_total,malware_names_json,threat_category,last_analysis_date,created_at)"
                   " VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (scan_id, d["submitted_hash"], d["algorithm"], 1 if d["is_valid"] else 0, result.get("detection_count", 0),
                    result.get("engine_total", 0), _j(d.get("names", [])), d.get("category"), d.get("last_analysis"), ts))
    for e in result.get("engines", []):
        db.execute("INSERT INTO threat_detections(scan_id,engine_name,status,verdict,detail,checked_at) VALUES(?,?,?,?,?,?)",
                   (scan_id, e.get("engine", ""), e.get("status", ""), e.get("verdict", ""), str(e.get("detail", ""))[:500], ts))
    db.commit()
    return scan_id


def get_scan(scan_id):
    row = get_db().execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return None
    try:
        result = json.loads(row["result_json"] or "{}")
    except ValueError:
        result = {}
    result.update(scan_id=row["id"], scan_type=row["scan_type"], classification=row["classification"],
                  analysis_status=row["analysis_status"], timestamp=row["created_at"])
    result.setdefault("subject", row["subject"])
    return result


def delete_scan(scan_id):
    db = get_db()
    cur = db.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    db.commit()
    return cur.rowcount > 0


def delete_all_scans():
    db = get_db()
    cur = db.execute("DELETE FROM scans")
    db.commit()
    return cur.rowcount


SORTS = {"date": "created_at", "type": "scan_type", "result": "classification", "detections": "detection_count", "status": "analysis_status"}


def list_history(q="", scan_type="", classification="", sort="date", direction="desc", page=1, per_page=25):
    where, args = [], []
    if scan_type in ("file", "application", "url", "hash", "email"):
        where.append("scan_type=?"); args.append(scan_type)
    if classification in ("MALICIOUS", "SUSPICIOUS", "CLEAN", "UNKNOWN", "ERROR"):
        where.append("classification=?"); args.append(classification)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(subject LIKE ? ESCAPE '\\' OR sha256 LIKE ? ESCAPE '\\')"); args += [like, like]
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    order = SORTS.get(sort, "created_at") + (" ASC" if direction == "asc" else " DESC") + ", id " + ("ASC" if direction == "asc" else "DESC")
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM scans" + clause, args).fetchone()[0]
    per_page = max(1, min(int(per_page), 200))
    page = max(1, int(page))
    rows = db.execute("SELECT id, scan_type, subject, sha256, classification, detection_count, engine_total, scan_engine,"
                      " analysis_status, created_at FROM scans" + clause + " ORDER BY " + order + " LIMIT ? OFFSET ?",
                      args + [per_page, (page - 1) * per_page]).fetchall()
    return [dict(r) for r in rows], total


def export_rows(**filters):
    rows, _ = list_history(page=1, per_page=200, **filters)
    return rows


def stats():
    """Every number on the dashboard is counted from real scan rows."""
    db = get_db()

    def count(sql, args=()):
        return db.execute(sql, args).fetchone()[0]

    by_type = {t: count("SELECT COUNT(*) FROM scans WHERE scan_type=?", (t,)) for t in ("file", "application", "url", "hash", "email")}
    by_class = {c: count("SELECT COUNT(*) FROM scans WHERE classification=?", (c,)) for c in ("MALICIOUS", "SUSPICIOUS", "CLEAN", "UNKNOWN", "ERROR")}
    history = db.execute(
        "SELECT substr(created_at,1,10) AS day, classification, COUNT(*) AS n FROM scans "
        "WHERE created_at >= datetime('now','-13 days','start of day') GROUP BY day, classification ORDER BY day").fetchall()
    recent = [dict(r) for r in db.execute(
        "SELECT id, scan_type, subject, classification, analysis_status, created_at FROM scans ORDER BY id DESC LIMIT 10").fetchall()]
    return {
        "files": by_type["file"], "applications": by_type["application"], "urls": by_type["url"], "hashes": by_type["hash"], "emails": by_type["email"],
        "malicious": by_class["MALICIOUS"], "suspicious": by_class["SUSPICIOUS"], "clean": by_class["CLEAN"],
        "unknown": by_class["UNKNOWN"], "failed": count("SELECT COUNT(*) FROM scans WHERE analysis_status='FAILED' OR classification='ERROR'"),
        "total": count("SELECT COUNT(*) FROM scans"), "by_type": by_type, "by_class": by_class,
        "history": [{"day": r["day"], "classification": r["classification"], "count": r["n"]} for r in history],
        "recent": recent,
    }


def integration_rows():
    return {r["provider"]: dict(r) for r in get_db().execute("SELECT * FROM api_integrations").fetchall()}


def record_integration(provider, status, error=""):
    db = get_db()
    ts = now()
    if status in ("OK", "CONNECTED"):
        db.execute("UPDATE api_integrations SET connection_status=?, last_check_at=?, last_success_at=?, last_error='', updated_at=? WHERE provider=?",
                   (status, ts, ts, ts, provider))
    else:
        db.execute("UPDATE api_integrations SET connection_status=?, last_check_at=?, last_error=?, updated_at=? WHERE provider=?",
                   (status, ts, str(error)[:300], ts, provider))
    db.commit()


def get_settings():
    return {r["setting_key"]: r["setting_value"] for r in get_db().execute("SELECT setting_key, setting_value FROM application_settings").fetchall()}


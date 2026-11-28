"""VirusTotal v3: hash and URL lookups. The key stays on the server."""
import base64
import threading
import time
from collections import deque
from datetime import datetime, timezone

import requests
from flask import current_app

from integrations import engine_result
from utils.hashing import EMPTY_SHA256

BASE = "https://www.virustotal.com/api/v3"
NAME = "VirusTotal"
_calls = deque()
_lock = threading.Lock()
MAX_WAIT = 8.0


def status():
    configured = bool(current_app.config.get("VT_API_KEY"))
    return {"slug": "virustotal", "name": NAME, "configured": configured,
            "state": "CONFIGURED" if configured else "NOT_CONFIGURED",
            "detail": "API key found in .env" if configured else "Add VT_API_KEY to the .env file.",
            "limit": f"{current_app.config.get('VT_RATE_PER_MIN', 4)} requests per minute"}


def _wait_for_slot(limit):
    """Client-side rate limiting. Returns False if the wait would be too long."""
    limit = max(1, int(limit))
    while True:
        with _lock:
            now = time.monotonic()
            while _calls and now - _calls[0] > 60:
                _calls.popleft()
            if len(_calls) < limit:
                _calls.append(now)
                return True
            wait = 60 - (now - _calls[0]) + 0.2
        if wait > MAX_WAIT:
            return False
        time.sleep(wait)


def _request(method, path, **kwargs):
    """Returns (status, json_or_None, detail)."""
    cfg = current_app.config
    if not cfg.get("VT_API_KEY"):
        return "NOT_CONFIGURED", None, "No VirusTotal API key. Add VT_API_KEY to the .env file."
    if not _wait_for_slot(cfg.get("VT_RATE_PER_MIN", 4)):
        return "RATE_LIMITED", None, "Local rate limit reached (%d requests per minute). Try again shortly." % cfg.get("VT_RATE_PER_MIN", 4)
    headers = {"x-apikey": cfg["VT_API_KEY"], "Accept": "application/json"}
    try:
        resp = requests.request(method, BASE + path, headers=headers, timeout=(5, cfg.get("SCAN_TIMEOUT", 30)),
                                allow_redirects=False, **kwargs)
    except requests.Timeout:
        return "TIMEOUT", None, "VirusTotal did not answer in time."
    except requests.RequestException:
        return "API_ERROR", None, "Could not reach VirusTotal. Check your internet connection."
    if resp.status_code == 404:
        return "NOT_FOUND", None, "VirusTotal has no record of this item."
    if resp.status_code == 429:
        return "RATE_LIMITED", None, "VirusTotal rate limit reached. Wait a minute and try again."
    if resp.status_code in (401, 403):
        return "API_ERROR", None, "VirusTotal rejected the API key. Check VT_API_KEY."
    if resp.status_code != 200:
        return "API_ERROR", None, "VirusTotal returned HTTP %d." % resp.status_code
    try:
        body = resp.json()
        if not isinstance(body, dict) or "data" not in body:
            raise ValueError
    except ValueError:
        return "API_ERROR", None, "VirusTotal returned an unexpected response."
    return "OK", body, ""


def _date(epoch):
    try:
        return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError, OSError):
        return None


def _parse(attrs, link):
    stats = attrs.get("last_analysis_stats") or {}
    malicious, suspicious = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    harmless, undetected = int(stats.get("harmless", 0)), int(stats.get("undetected", 0))
    total = malicious + suspicious + harmless + undetected
    results = attrs.get("last_analysis_results") or {}
    detections = [{"engine": r.get("engine_name") or k, "category": r.get("category"), "result": r.get("result")}
                  for k, r in results.items() if isinstance(r, dict) and r.get("category") in ("malicious", "suspicious")][:40]
    ptc = attrs.get("popular_threat_classification") or {}
    names = [x.get("value") for x in ptc.get("popular_threat_name", []) if x.get("value")]
    if not names:
        names = list(dict.fromkeys(d["result"] for d in detections if d.get("result")))[:10]
    cats = [x.get("value") for x in ptc.get("popular_threat_category", []) if x.get("value")]
    if total == 0:
        verdict = "UNKNOWN"
    elif malicious or suspicious:
        verdict = "DETECTED"
    else:
        verdict = "NO_DETECTION"
    return {"malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected, "total": total,
            "names": names, "category": cats[0] if cats else None, "label": ptc.get("suggested_threat_label"),
            "last_analysis": _date(attrs.get("last_analysis_date")), "detections": detections, "link": link}, verdict


def lookup_hash(file_hash):
    file_hash = file_hash.strip().lower()
    state, body, detail = _request("GET", f"/files/{file_hash}")
    if state == "NOT_FOUND":
        return engine_result(NAME, state, "VirusTotal has no record of this hash. That does not mean it is safe.", malicious=0, suspicious=0, total=0,
                             names=[], detections=[])
    if state != "OK":
        return engine_result(NAME, state, detail, malicious=0, suspicious=0, total=0, names=[], detections=[])
    data, verdict = _parse(body["data"].get("attributes", {}), f"https://www.virustotal.com/gui/file/{file_hash}")
    note = (f"{data['malicious']} malicious and {data['suspicious']} suspicious out of {data['total']} engines."
            if data["total"] else "VirusTotal has the item but no completed analysis.")
    return engine_result(NAME, "OK", note, verdict=verdict, **data)


def lookup_url(url):
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    state, body, detail = _request("GET", f"/urls/{uid}")
    if state == "NOT_FOUND":
        return engine_result(NAME + " (URL)", state, "VirusTotal has not analysed this URL before. No verdict is available.",
                             malicious=0, suspicious=0, total=0, names=[], detections=[])
    if state != "OK":
        return engine_result(NAME + " (URL)", state, detail, malicious=0, suspicious=0, total=0, names=[], detections=[])
    data, verdict = _parse(body["data"].get("attributes", {}), f"https://www.virustotal.com/gui/url/{uid}")
    note = f"{data['malicious']} malicious and {data['suspicious']} suspicious out of {data['total']} engines."
    return engine_result(NAME + " (URL)", "OK", note, verdict=verdict, **data)


def test_connection():
    """Used by the Threat Intelligence page. Looks up a known harmless hash (the empty file)."""
    r = lookup_hash(EMPTY_SHA256)
    if r["status"] in ("OK", "NOT_FOUND"):
        return "OK", "Connected. The API key was accepted."
    return r["status"], r["detail"]

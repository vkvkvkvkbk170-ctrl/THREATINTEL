"""MetaDefender Cloud (OPSWAT): hash lookups. A second opinion and a fallback for VirusTotal."""
import re
from datetime import datetime, timezone

import requests
from flask import current_app

from integrations import engine_result

BASE = "https://api.metadefender.com/v4"
NAME = "MetaDefender"
_HASH_RE = re.compile(r"^[0-9a-f]{32,64}$")


def status():
    configured = bool(current_app.config.get("MD_API_KEY"))
    return {"slug": "metadefender", "name": NAME, "configured": configured,
            "state": "CONFIGURED" if configured else "NOT_CONFIGURED",
            "detail": "API key found in .env" if configured else "Add MD_API_KEY to the .env file.",
            "limit": "Community key: about 1,000 hash lookups per day"}


def _request(path):
    """Returns (status, json_or_None, detail)."""
    cfg = current_app.config
    key = cfg.get("MD_API_KEY")
    if not key:
        return "NOT_CONFIGURED", None, "No MetaDefender API key. Add MD_API_KEY to the .env file."
    try:
        resp = requests.get(BASE + path, headers={"apikey": key, "Accept": "application/json"},
                            timeout=(5, cfg.get("SCAN_TIMEOUT", 30)), allow_redirects=False)
    except requests.Timeout:
        return "TIMEOUT", None, "MetaDefender did not answer in time."
    except requests.RequestException:
        return "API_ERROR", None, "Could not reach MetaDefender. Check your internet connection."
    if resp.status_code == 404:
        return "NOT_FOUND", None, "MetaDefender has no record of this item."
    if resp.status_code == 429:
        return "RATE_LIMITED", None, "MetaDefender rate limit reached. Try again later."
    if resp.status_code in (401, 403):
        return "API_ERROR", None, "MetaDefender rejected the API key. Check MD_API_KEY."
    if resp.status_code != 200:
        return "API_ERROR", None, "MetaDefender returned HTTP %d." % resp.status_code
    try:
        body = resp.json()
    except ValueError:
        return "API_ERROR", None, "MetaDefender returned an unexpected response."
    if not isinstance(body, dict):
        return "API_ERROR", None, "MetaDefender returned an unexpected response."
    return "OK", body, ""


def _date(text):
    try:
        dt = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        return None


def lookup_hash(file_hash):
    file_hash = file_hash.strip().lower()
    empty = dict(malicious=0, suspicious=0, total=0, names=[], detections=[])
    if not _HASH_RE.match(file_hash):
        return engine_result(NAME, "API_ERROR", "Not a valid hash.", **empty)
    state, body, detail = _request(f"/hash/{file_hash}")
    # A missing hash can come back as {"<hash>": "Not Found"}
    if state == "OK" and any(isinstance(v, str) and v.lower() == "not found" for v in body.values()):
        state = "NOT_FOUND"
    if state == "NOT_FOUND":
        return engine_result(NAME, state, "MetaDefender has no record of this hash. That does not mean it is safe.", **empty)
    if state != "OK":
        return engine_result(NAME, state, detail, **empty)

    results = body.get("scan_results") or {}
    details = results.get("scan_details") or {}
    malicious = suspicious = clean = 0
    detections = []
    for engine, r in details.items():
        if not isinstance(r, dict):
            continue
        code = r.get("scan_result_i")          # 0 clean, 1 infected, 2 suspicious; other codes mean no usable verdict
        if code == 1:
            malicious += 1
        elif code == 2:
            suspicious += 1
        elif code == 0:
            clean += 1
        if code in (1, 2):
            detections.append({"engine": engine, "category": "malicious" if code == 1 else "suspicious",
                               "result": r.get("threat_found") or None})
    total = malicious + suspicious + clean
    names = list(dict.fromkeys(d["result"] for d in detections if d.get("result")))[:10]
    if total == 0:
        verdict = "UNKNOWN"
    elif malicious or suspicious:
        verdict = "DETECTED"
    else:
        verdict = "NO_DETECTION"
    note = (f"{malicious} malicious and {suspicious} suspicious out of {total} engines."
            if total else "MetaDefender has the item but no completed analysis.")
    return engine_result(NAME, "OK", note, verdict=verdict, malicious=malicious, suspicious=suspicious,
                         harmless=clean, undetected=0, total=total, names=names, category=None, label=None,
                         last_analysis=_date(results.get("start_time")), detections=detections[:40], link=None)


def test_connection():
    """Used by the Threat Intelligence page. Checks the key without using up a hash lookup."""
    state, _body, detail = _request("/apikey")
    if state == "OK":
        return "OK", "Connected. The API key was accepted."
    return state, detail

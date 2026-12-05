"""MetaDefender Cloud URL reputation (v4). Used when VirusTotal cannot give a verdict for a URL."""
from urllib.parse import quote

import requests
from flask import current_app

from integrations import engine_result

NAME = "MetaDefender (URL)"
BASE = "https://api.metadefender.com/v4/url/"


def lookup_url(url):
    cfg = current_app.config
    empty = dict(malicious=0, suspicious=0, total=0, names=[], detections=[])
    key = cfg.get("MD_API_KEY")
    if not key:
        return engine_result(NAME, "NOT_CONFIGURED", "No MetaDefender API key. Add MD_API_KEY to the .env file.", **empty)
    try:
        resp = requests.get(BASE + quote(url, safe=""), headers={"apikey": key, "Accept": "application/json"},
                            timeout=(5, cfg.get("SCAN_TIMEOUT", 30)), allow_redirects=False)
    except requests.Timeout:
        return engine_result(NAME, "TIMEOUT", "MetaDefender did not answer in time.", **empty)
    except requests.RequestException:
        return engine_result(NAME, "API_ERROR", "Could not reach MetaDefender. Check your internet connection.", **empty)
    if resp.status_code == 404:
        return engine_result(NAME, "NOT_FOUND", "MetaDefender has no record of this URL.", **empty)
    if resp.status_code == 429:
        return engine_result(NAME, "RATE_LIMITED", "MetaDefender daily limit reached.", **empty)
    if resp.status_code in (401, 403):
        return engine_result(NAME, "API_ERROR", "MetaDefender rejected the API key. Check MD_API_KEY.", **empty)
    if resp.status_code != 200:
        return engine_result(NAME, "API_ERROR", "MetaDefender returned HTTP %d." % resp.status_code, **empty)
    try:
        results = resp.json().get("lookup_results") or {}
        detected = int(results.get("detected_by") or 0)
        sources = [s for s in (results.get("sources") or []) if isinstance(s, dict)]
    except (ValueError, AttributeError, TypeError):
        return engine_result(NAME, "API_ERROR", "MetaDefender returned an unexpected response.", **empty)
    names = list(dict.fromkeys(str(s.get("assessment")) for s in sources if s.get("assessment")))[:10]
    detections = [{"engine": s.get("provider"), "category": "malicious", "result": s.get("assessment")} for s in sources][:40]
    if detected:
        return engine_result(NAME, "OK", f"{detected} reputation source(s) flagged this URL.", verdict="DETECTED", malicious=detected,
                             suspicious=0, total=max(detected, len(sources)), names=names, category=None, last_analysis=None,
                             detections=detections, link=None)
    return engine_result(NAME, "OK", "MetaDefender reports no detections. This does not prove the URL is safe.", verdict="UNKNOWN",
                         malicious=0, suspicious=0, total=0, names=[], category=None, last_analysis=None, detections=[], link=None)

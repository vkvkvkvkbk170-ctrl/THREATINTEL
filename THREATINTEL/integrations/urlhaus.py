"""URLhaus (abuse.ch) URL lookup. Tells you whether a URL is a KNOWN malware distribution URL."""
import requests
from flask import current_app

from integrations import engine_result

NAME = "URLhaus"
URL = "https://urlhaus-api.abuse.ch/v1/url/"


def lookup_url(url):
    cfg = current_app.config
    empty = dict(malicious=0, suspicious=0, total=0, names=[], detections=[])
    key = cfg.get("ABUSECH_API_KEY")
    if not key:
        return engine_result(NAME, "NOT_CONFIGURED", "No abuse.ch key. Add ABUSECH_API_KEY to the .env file.", **empty)
    try:
        resp = requests.post(URL, data={"url": url}, headers={"Auth-Key": key},
                             timeout=(5, cfg.get("SCAN_TIMEOUT", 30)), allow_redirects=False)
    except requests.Timeout:
        return engine_result(NAME, "TIMEOUT", "URLhaus did not answer in time.", **empty)
    except requests.RequestException:
        return engine_result(NAME, "API_ERROR", "Could not reach URLhaus. Check your internet connection.", **empty)
    if resp.status_code == 429:
        return engine_result(NAME, "RATE_LIMITED", "URLhaus rate limit reached.", **empty)
    if resp.status_code in (401, 403):
        return engine_result(NAME, "API_ERROR", "URLhaus rejected the key. Check ABUSECH_API_KEY.", **empty)
    if resp.status_code != 200:
        return engine_result(NAME, "API_ERROR", "URLhaus returned HTTP %d." % resp.status_code, **empty)
    try:
        body = resp.json()
        state = str(body.get("query_status") or "")
    except (ValueError, AttributeError):
        return engine_result(NAME, "API_ERROR", "URLhaus returned an unexpected response.", **empty)
    if state == "no_results":
        return engine_result(NAME, "NOT_FOUND", "URLhaus has no record of this URL.", **empty)
    if state != "ok":
        return engine_result(NAME, "API_ERROR", "URLhaus answered '%s'." % (state or "unknown"), **empty)
    names = [str(t) for t in (body.get("tags") or []) if t][:10]
    threat = body.get("threat") or "malware_download"
    note = "currently offline" if str(body.get("url_status")) == "offline" else "active"
    return engine_result(NAME, "OK", "URLhaus lists this URL as malware distribution (%s)." % note, verdict="DETECTED",
                         malicious=1, suspicious=0, total=1, names=names, category=threat,
                         last_analysis=body.get("date_added"),
                         detections=[{"engine": NAME, "category": "malicious", "result": threat}],
                         link=body.get("urlhaus_reference"))


def status():
    configured = bool(current_app.config.get("ABUSECH_API_KEY"))
    return {"slug": "urlhaus", "name": NAME, "configured": configured,
            "state": "CONFIGURED" if configured else "NOT_CONFIGURED",
            "detail": "API key found in .env" if configured else "Add ABUSECH_API_KEY to the .env file.",
            "limit": "Free abuse.ch key, fair use"}


def test_connection():
    """Asks about a harmless dummy item. 'No record' means the key was accepted."""
    r = lookup_url("http://example.invalid/threatintel-test")
    if r["status"] in ("OK", "NOT_FOUND"):
        return "OK", "Connected. The API key was accepted."
    return r["status"], r["detail"]

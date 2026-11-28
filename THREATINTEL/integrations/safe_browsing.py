"""Google Safe Browsing v4 (optional). The key stays on the server."""
import requests
from flask import current_app

from integrations import engine_result

NAME = "Google Safe Browsing"
ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def status():
    configured = bool(current_app.config.get("SAFE_BROWSING_API_KEY"))
    return {"slug": "safe_browsing", "name": NAME, "configured": configured,
            "state": "CONFIGURED" if configured else "NOT_CONFIGURED",
            "detail": "API key found in .env" if configured else "Optional. Add SAFE_BROWSING_API_KEY to the .env file.",
            "limit": "Google quota applies"}


def lookup_url(url):
    cfg = current_app.config
    key = cfg.get("SAFE_BROWSING_API_KEY")
    if not key:
        return engine_result(NAME, "NOT_CONFIGURED", "No API key. Add SAFE_BROWSING_API_KEY to the .env file.", matches=[])
    body = {"client": {"clientId": "threatintel-local", "clientVersion": cfg.get("APP_VERSION", "1.0.0")},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    try:
        resp = requests.post(ENDPOINT, params={"key": key}, json=body, timeout=(5, cfg.get("SCAN_TIMEOUT", 30)))
    except requests.Timeout:
        return engine_result(NAME, "TIMEOUT", "Google Safe Browsing did not answer in time.", matches=[])
    except requests.RequestException:
        return engine_result(NAME, "API_ERROR", "Could not reach Google Safe Browsing.", matches=[])
    if resp.status_code == 429:
        return engine_result(NAME, "RATE_LIMITED", "Google Safe Browsing quota reached.", matches=[])
    if resp.status_code in (400, 401, 403):
        return engine_result(NAME, "API_ERROR", "Google rejected the request. Check SAFE_BROWSING_API_KEY and that the API is enabled.", matches=[])
    if resp.status_code != 200:
        return engine_result(NAME, "API_ERROR", f"Google Safe Browsing returned HTTP {resp.status_code}.", matches=[])
    try:
        matches = resp.json().get("matches", [])
    except ValueError:
        return engine_result(NAME, "API_ERROR", "Unexpected response from Google Safe Browsing.", matches=[])
    if matches:
        types = sorted({m.get("threatType", "THREAT") for m in matches})
        return engine_result(NAME, "OK", "Listed as: " + ", ".join(types), verdict="DETECTED", matches=types)
    return engine_result(NAME, "OK", "Not on Google's lists. This does not prove the site is safe.", verdict="NO_DETECTION", matches=[])


def test_connection():
    r = lookup_url("https://example.com/")
    return ("OK", "Connected. The API key was accepted.") if r["status"] == "OK" else (r["status"], r["detail"])

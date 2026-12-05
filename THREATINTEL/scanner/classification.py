"""One place that turns engine answers and static findings into MALICIOUS / SUSPICIOUS / CLEAN / UNKNOWN.

Rules (strict on purpose):
  * MALICIOUS  - ClamAV detected it, or VirusTotal engines flagged it at or above the threshold.
  * SUSPICIOUS - fewer VirusTotal detections, a YARA match, or at least one high-severity static indicator.
  * CLEAN      - at least one engine returned real data with zero detections AND no static indicator of medium
                 severity or higher. A missing record or a failed engine never produces CLEAN.
  * UNKNOWN    - everything else, including "no engine could answer".
"""

DISCLAIMER = ("Automated security analysis cannot guarantee that an object is completely safe. Results depend on "
              "available detection engines, threat intelligence coverage, and analysis capabilities.")

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}


def indicator(severity, text):
    return {"severity": severity, "text": text}


def detection_counts(engines):
    """Returns (detections, engines_that_answered)."""
    detections = answered = 0
    for e in engines:
        if e.get("status") != "OK":
            continue
        if e["engine"].startswith(("VirusTotal", "MetaDefender")):
            if e.get("total", 0) > 0:
                answered += e["total"]
                detections += e.get("malicious", 0)
        else:
            answered += 1
            if e.get("verdict") == "DETECTED":
                detections += 1
    return detections, answered


def classify(engines, indicators, threshold=3):
    ok = [e for e in engines if e.get("status") == "OK"]
    by = {e["engine"]: e for e in ok}
    vt = next((e for e in ok if e["engine"].startswith(("VirusTotal", "MetaDefender"))), None)
    top = max((SEVERITY_ORDER[i["severity"]] for i in indicators), default=0)

    if by.get("ClamAV", {}).get("verdict") == "DETECTED":
        return "MALICIOUS", "Detected by ClamAV."
    for _n in ("MalwareBazaar", "URLhaus"):
        if by.get(_n, {}).get("verdict") == "DETECTED":
            return "MALICIOUS", _n + " lists this as known malware."
    if vt and vt.get("malicious", 0) >= max(1, threshold):
        return "MALICIOUS", f"{vt['malicious']} {vt['engine']} sources flagged this as malicious."
    if vt and (vt.get("malicious", 0) or vt.get("suspicious", 0)):
        return "SUSPICIOUS", f"{vt['engine']} reports {vt.get('malicious', 0)} malicious and {vt.get('suspicious', 0)} suspicious detections (below the malicious threshold of {threshold})."
    if by.get("YARA", {}).get("verdict") == "DETECTED":
        return "SUSPICIOUS", "A YARA rule matched: " + ", ".join(by["YARA"].get("matches", [])) + "."
    if top >= 3:
        return "SUSPICIOUS", "Static analysis found high-severity indicators."
    got_data = any(e.get("verdict") == "NO_DETECTION" for e in ok)
    if got_data and top < 2:
        return "CLEAN", "No engine detected a threat and static analysis found nothing significant. This is not a guarantee of safety."
    if top == 2:
        return "UNKNOWN", "Static analysis found medium-severity indicators but no engine could confirm a verdict."
    if not ok:
        return "UNKNOWN", "No detection engine was able to answer, so no verdict is possible."
    return "UNKNOWN", "Not enough reliable intelligence for a verdict."


def analysis_status(engines):
    failed = [e for e in engines if e.get("status") in ("API_ERROR", "TIMEOUT", "RATE_LIMITED")]
    return "PARTIAL" if failed else "COMPLETED"

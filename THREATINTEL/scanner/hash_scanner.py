"""Hash Scanner: validates MD5 / SHA-1 / SHA-256 and asks VirusTotal. No record is never reported as clean."""
from integrations import virustotal
from scanner.common import finish, new_result
from security.validation import normalize_hash


def scan_hash(raw_hash):
    algo, value = normalize_hash(raw_hash)          # raises ValidationError with a friendly message
    vt = virustotal.lookup_hash(value)
    result = new_result("hash", value, value if algo == "SHA-256" else None)
    ok = vt["status"] == "OK"
    category = vt.get("category") or ("Detected, category not provided" if ok and vt.get("malicious") else None)
    rows = [["Submitted hash", value], ["Hash algorithm", algo], ["Hash validity", "Valid (correct length, hexadecimal)"]]
    if ok:
        rows += [["Detection count", f"{vt['malicious']} malicious, {vt['suspicious']} suspicious"], ["Total engines", str(vt["total"])],
                 ["Malware names", ", ".join(vt["names"]) or "none reported"], ["Threat category", category or "none reported"],
                 ["Last analysis date", vt.get("last_analysis") or "not available"]]
        if vt.get("link"):
            rows.append(["VirusTotal report", vt["link"]])
    else:
        why = {"NOT_FOUND": "VirusTotal has no record", "NOT_CONFIGURED": "NOT_CONFIGURED"}.get(vt["status"], vt["status"])
        rows += [["Detection count", f"Not available ({why})"], ["Total engines", "Not available"], ["Malware names", "Not available"],
                 ["Threat category", "Not available"], ["Last analysis date", "Not available"]]
    rows.append(["Scan timestamp", result["timestamp"] + " UTC"])
    result["sections"] = [{"title": "Hash information", "rows": rows}]
    result["_db"] = {"hash_analysis": {"submitted_hash": value, "algorithm": algo, "is_valid": True, "names": vt.get("names", []),
                                       "category": category, "last_analysis": vt.get("last_analysis")}}
    extra = ""
    if vt["status"] == "NOT_FOUND":
        extra = "A missing record does not mean the file is safe."
    elif vt["status"] == "NOT_CONFIGURED":
        extra = "Add VT_API_KEY to the .env file to check this hash."
    out = finish(result, [vt], [], extra)
    if vt["status"] != "OK" and out["classification"] != "UNKNOWN":
        out["classification"] = "UNKNOWN"
    return out

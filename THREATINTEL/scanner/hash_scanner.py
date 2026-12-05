"""Hash Scanner: validates MD5 / SHA-1 / SHA-256 and asks VirusTotal, then MetaDefender if VirusTotal cannot answer.
No record is never reported as clean."""
from integrations import metadefender, virustotal
from scanner.common import finish, new_result
from security.validation import normalize_hash


def _lookup(value):
    """VirusTotal, then MetaDefender, then MalwareBazaar. Returns (engine result to show, every engine asked)."""
    from integrations import malwarebazaar
    asked = []
    for fn in (virustotal.lookup_hash, metadefender.lookup_hash, malwarebazaar.lookup_hash):
        r = fn(value)
        if r["status"] == "NOT_CONFIGURED" and asked:
            continue
        asked.append(r)
        if r["status"] == "OK":
            return r, asked
    shown = next((e for e in asked if e["status"] != "NOT_CONFIGURED"), asked[0])
    return shown, asked

def scan_hash(raw_hash):
    algo, value = normalize_hash(raw_hash)          # raises ValidationError with a friendly message
    r, engines = _lookup(value)
    result = new_result("hash", value, value if algo == "SHA-256" else None)
    ok = r["status"] == "OK"
    category = r.get("category") or ("Detected, category not provided" if ok and r.get("malicious") else None)
    rows = [["Submitted hash", value], ["Hash algorithm", algo], ["Hash validity", "Valid (correct length, hexadecimal)"]]
    if ok:
        rows += [["Answered by", r["engine"]],
                 ["Detection count", f"{r['malicious']} malicious, {r['suspicious']} suspicious"], ["Total engines", str(r["total"])],
                 ["Malware names", ", ".join(r["names"]) or "none reported"], ["Threat category", category or "none reported"],
                 ["Last analysis date", r.get("last_analysis") or "not available"]]
        if r.get("link"):
            rows.append([f"{r['engine']} report", r["link"]])
    else:
        why = {"NOT_FOUND": f"{r['engine']} has no record", "NOT_CONFIGURED": "NOT_CONFIGURED"}.get(r["status"], r["status"])
        rows += [["Detection count", f"Not available ({why})"], ["Total engines", "Not available"], ["Malware names", "Not available"],
                 ["Threat category", "Not available"], ["Last analysis date", "Not available"]]
    rows.append(["Scan timestamp", result["timestamp"] + " UTC"])
    result["sections"] = [{"title": "Hash information", "rows": rows}]
    result["_db"] = {"hash_analysis": {"submitted_hash": value, "algorithm": algo, "is_valid": True, "names": r.get("names", []),
                                       "category": category, "last_analysis": r.get("last_analysis")}}
    extra = ""
    if all(e["status"] == "NOT_FOUND" for e in engines):
        extra = "A missing record does not mean the file is safe."
    elif all(e["status"] == "NOT_CONFIGURED" for e in engines):
        extra = "Add VT_API_KEY or MD_API_KEY to the .env file to check this hash."
    out = finish(result, engines, [], extra)
    if not ok and out["classification"] != "UNKNOWN":
        out["classification"] = "UNKNOWN"
    return out

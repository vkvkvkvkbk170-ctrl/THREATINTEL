"""URL Scanner: heuristics, DNS, TLS, redirects (SSRF-safe), domain age, VirusTotal, Safe Browsing. Site content is never downloaded."""
import re
import socket
import ssl
import unicodedata
from datetime import datetime, timezone
from urllib.parse import unquote, urlparse

import requests
from flask import current_app

from scanner.classification import indicator
from scanner.common import finish, new_result, url_engines
from security.ssrf_protection import SSRFError, check_url, follow_redirects
from security.validation import normalize_url

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "t.ly"}
BAD_TLDS = {"top", "xyz", "click", "gq", "tk", "ml", "cf", "ga", "work", "zip", "mov", "loan", "rest", "icu", "cfd", "sbs", "monster", "buzz", "country"}
KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "confirm", "banking", "wallet", "password", "suspend", "unlock", "billing", "invoice", "support", "recover"]
BRANDS = ["paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook", "instagram", "whatsapp", "binance", "coinbase", "dhl", "fedex",
          "usps", "hsbc", "chase", "wellsfargo", "sbi", "hdfc", "icici", "paytm", "outlook", "office365", "dropbox", "docusign", "linkedin", "telegram"]
TWO_LEVEL = {"co.uk", "org.uk", "ac.uk", "com.au", "co.in", "co.jp", "com.br", "co.za", "com.cn", "co.nz", "com.mx", "net.in"}


def registered_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def script_names(label):
    scripts = set()
    for ch in label:
        if ch.isalpha():
            try:
                scripts.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    return scripts


def heuristics(url, parsed, host):
    out = []
    reg = registered_domain(host)
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) or re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", host) or ":" in host:
        out.append(indicator("high", "The address is a raw IP number instead of a domain name."))
    if parsed.scheme != "https":
        out.append(indicator("low", "Does not use HTTPS."))
    if parsed.username or parsed.password or "@" in parsed.netloc:
        out.append(indicator("high", "The URL contains '@' - the real host is the part after it."))
    if host.startswith("xn--") or ".xn--" in host:
        out.append(indicator("high", "Punycode (internationalised) host name - can imitate another site with look-alike letters."))
    try:
        decoded = host.encode("ascii").decode("idna")
    except UnicodeError:
        decoded = host
    if any(ord(c) > 127 for c in decoded):
        if any(len(script_names(label)) > 1 for label in decoded.split(".")):
            out.append(indicator("high", "A host label mixes alphabets (for example Latin and Cyrillic) - a homograph attack."))
        else:
            out.append(indicator("medium", "The host name uses non-ASCII letters (possible homograph)."))
    if host.count(".") >= 4:
        out.append(indicator("medium", f"Many subdomain levels ({host.count('.')} dots)."))
    if len(url) > 100:
        out.append(indicator("low" if len(url) <= 200 else "medium", f"Long URL ({len(url)} characters)."))
    tld = host.rsplit(".", 1)[-1]
    if tld in BAD_TLDS:
        out.append(indicator("medium", f".{tld} is frequently abused for short-lived phishing sites."))
    if host in SHORTENERS or reg in SHORTENERS:
        out.append(indicator("medium", "A URL shortener hides the real destination."))
    if parsed.port and parsed.port not in (80, 443):
        out.append(indicator("medium", f"Unusual port {parsed.port}."))
    kw = [k for k in KEYWORDS if k in (host + unquote(parsed.path).lower())]
    if kw:
        out.append(indicator("low" if len(kw) == 1 else "medium", "Credential-style words: " + ", ".join(kw[:6]) + "."))
    for b in BRANDS:
        if b in host and reg.split(".")[0] != b:
            out.append(indicator("high", f"The brand name '{b}' appears in the host but the real domain is {reg}."))
            break
    squat = host.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s").replace("rn", "m").replace("vv", "w")
    if squat != host:
        for b in BRANDS:
            if b in squat and b not in host:
                out.append(indicator("high", f"Character swaps imitate the brand '{b}'."))
                break
    if host.count("-") >= 3:
        out.append(indicator("low", "Many hyphens in the host name."))
    if re.search(r"%[0-9a-f]{2}", url, re.I):
        out.append(indicator("low", "Percent-encoded characters in the URL."))
    if re.search(r"(?i)\.(exe|scr|msi|apk|bat|js|vbs|jar|zip|rar)(\?|$)", parsed.path):
        out.append(indicator("medium", "The link points directly to a downloadable program or archive."))
    return out


def tls_status(host, ip, port):
    """Connects to the already-validated address and reads the certificate. Never sends any request."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        return "INVALID", f"Certificate rejected: {exc.verify_message}", [], True
    except (OSError, ssl.SSLError) as exc:
        return "UNAVAILABLE", f"Could not complete a TLS handshake ({exc.__class__.__name__}).", [], False
    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) if cert.get("notAfter") else None
    left = (expires - datetime.now(timezone.utc)).days if expires else None
    rows = [["Protocol", version], ["Issued to", subject.get("commonName", "n/a")], ["Issued by", issuer.get("organizationName") or issuer.get("commonName", "n/a")],
            ["Valid from", cert.get("notBefore", "n/a")], ["Valid until", cert.get("notAfter", "n/a")],
            ["Days left", str(left) if left is not None else "n/a"]]
    return "VALID", "Valid certificate chain and host name.", rows, False


def domain_age(domain):
    """Registration date with RDAP, registry RDAP and WHOIS fallbacks. Returns (text, days or None, note)."""
    from utils.domain_lookup import lookup
    return lookup(domain)


def scan_url(raw_url):
    url = normalize_url(raw_url)                      # raises ValidationError
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    protocol = parsed.scheme.lower()
    port = parsed.port or (443 if protocol == "https" else 80)
    indicators = heuristics(url, parsed, host)
    result = new_result("url", url)
    rows = [["Submitted URL", url], ["Domain", host], ["Registered domain", registered_domain(host)], ["Protocol", protocol.upper()]]
    result["sections"] = [{"title": "URL information", "rows": rows}]
    ips, dns_note, blocked = [], "", ""
    try:
        _p, ips = check_url(url)
    except SSRFError as exc:
        if exc.kind == "unresolved":
            dns_note = str(exc)
        else:
            blocked = str(exc)
    if blocked:
        indicators.append(indicator("high", blocked))
        rows += [["IP address", "Blocked (internal address)"], ["Network checks", "Not performed. Internal and private addresses are never contacted."],
                 ["Scan timestamp", result["timestamp"] + " UTC"]]
        result["warnings"].append(blocked)
        res = finish(result, [], indicators, "The destination was not contacted because it points to an internal address.")
        res["analysis_status"] = "BLOCKED"
        res["classification"] = "SUSPICIOUS"
        res["_db"] = {"url_analysis": {"submitted_url": url, "domain": host, "protocol": protocol, "ips": [], "ssl_status": "NOT_CHECKED", "dns": [], "redirects": []}}
        return res

    rows.append(["IP address", ", ".join(ips) if ips else (dns_note or "Not resolved")])
    if dns_note:
        indicators.append(indicator("medium", "The domain does not resolve. It may not exist or may be offline."))
    age_text, age_days, age_note = ("Not available", None, "")
    ssl_state, ssl_detail, ssl_rows = "NOT_CHECKED", "", []
    chain = {"hops": [], "final_url": url, "blocked": "", "error": ""}
    if ips:
        if re.fullmatch(r"[0-9.:a-f]+", host) is None:
            age_text, age_days, age_note = domain_age(registered_domain(host))
        if age_days is not None and age_days < 30:
            indicators.append(indicator("high", f"The domain was registered only {age_days} days ago."))
        elif age_days is not None and age_days < 180:
            indicators.append(indicator("low", f"The domain is fairly new ({age_days} days old)."))
        if protocol == "https":
            ssl_state, ssl_detail, ssl_rows, bad = tls_status(host, ips[0], port)
            if ssl_state == "INVALID":
                indicators.append(indicator("high", ssl_detail))
            elif ssl_state == "UNAVAILABLE":
                indicators.append(indicator("low", ssl_detail))
            elif ssl_rows and ssl_rows[-1][1].lstrip("-").isdigit() and int(ssl_rows[-1][1]) < 14:
                indicators.append(indicator("medium", f"The certificate expires in {ssl_rows[-1][1]} days."))
        else:
            ssl_state, ssl_detail = "NO_TLS", "The URL uses plain HTTP, so there is no certificate."
        chain = follow_redirects(url)
        if chain["blocked"]:
            indicators.append(indicator("high", chain["blocked"]))
        if len(chain["hops"]) > 3:
            indicators.append(indicator("medium", f"{len(chain['hops']) - 1} redirects before the final page."))
        if chain["hops"]:
            final_host = (urlparse(chain["final_url"]).hostname or "").lower()
            if final_host and registered_domain(final_host) != registered_domain(host):
                indicators.append(indicator("medium", f"Redirects to a different domain ({registered_domain(final_host)})."))
    rows.append(["Domain registration", age_text + (f" - {age_note}" if age_note else "")])
    rows.append(["SSL certificate status", f"{ssl_state}: {ssl_detail}" if ssl_detail else ssl_state])
    rows.append(["Scan timestamp", result["timestamp"] + " UTC"])
    if ssl_rows:
        result["sections"].append({"title": "TLS certificate", "rows": ssl_rows})
    result["sections"].append({"title": "DNS information", "rows": [["Resolved addresses", ", ".join(ips) or "none"],
                                                                     ["Reverse check", "Each address was checked against private, loopback, link-local and cloud-metadata ranges."]]})
    if chain["hops"] or chain["error"]:
        hop_rows = [[f"Step {i + 1}: HTTP {h['status']}", h["url"]] for i, h in enumerate(chain["hops"])]
        if chain["error"]:
            hop_rows.append(["Result", chain["error"]])
        else:
            hop_rows.append(["Final destination", chain["final_url"]])
        result["sections"].append({"title": "Redirect information", "rows": hop_rows})
    engines = url_engines(url)
    result["_db"] = {"url_analysis": {"submitted_url": url, "domain": host, "protocol": protocol, "ips": ips, "ssl_status": ssl_state,
                                      "dns": ips, "redirects": [{"url": h["url"], "status": h["status"]} for h in chain["hops"]], "domain_age": age_text}}
    return finish(result, engines, indicators, "No page content was downloaded or executed.")

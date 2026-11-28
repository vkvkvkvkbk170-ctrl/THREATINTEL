"""Domain registration date with three fallbacks, so one failing service does not mean "Not available".

Order: (1) rdap.org  (2) the registry's own RDAP server (Verisign for .com/.net)  (3) classic WHOIS on port 43,
found through whois.iana.org. Results are cached for an hour. Only the domain name is ever sent.
"""
import re
import socket
import threading
import time
from datetime import datetime, timezone

import requests

CACHE_SECONDS = 3600
_cache, _lock = {}, threading.Lock()
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")        # a real host name, never a bare IP number
CREATED_KEYS = re.compile(r"^\s*(creation date|created on|created|registered on|registration time|domain registration date|registered)\s*:\s*(.+?)\s*$", re.I | re.M)
FORMATS = ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y", "%d-%b-%Y %H:%M:%S",
           "%Y.%m.%d", "%d.%m.%Y", "%d-%m-%Y", "%Y/%m/%d", "%b %d %Y", "%d %b %Y")
REGISTRY_RDAP = {"com": "https://rdap.verisign.com/com/v1/domain/", "net": "https://rdap.verisign.com/net/v1/domain/"}


def parse_date(text):
    text = text.strip().replace("Z", "+00:00")
    text = re.sub(r"\s*\(.*?\)\s*$", "", text)
    for fmt in FORMATS:
        for candidate in (text, text.split(" ")[0], text[:10]):
            try:
                when = datetime.strptime(candidate, fmt)
                return when if when.tzinfo else when.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _rdap(url):
    resp = requests.get(url, timeout=(4, 8), headers={"Accept": "application/rdap+json"}, allow_redirects=True)
    if resp.status_code != 200:
        raise ValueError(f"HTTP {resp.status_code}")
    for ev in resp.json().get("events", []):
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            when = parse_date(ev["eventDate"])
            if when:
                return when
    raise ValueError("no registration date published")


def _whois_query(server, query):
    with socket.create_connection((server, 43), timeout=6) as sock:
        sock.settimeout(6)
        sock.sendall((query + "\r\n").encode("ascii"))
        data = b""
        while len(data) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    return data.decode("utf-8", "replace")


def _whois(domain):
    tld = domain.rsplit(".", 1)[-1]
    reply = _whois_query("whois.iana.org", tld)
    m = re.search(r"^\s*(?:refer|whois)\s*:\s*(\S+)", reply, re.I | re.M)
    server = m.group(1).lower() if m else ""
    if not HOST_RE.match(server):
        raise ValueError("no WHOIS server for this domain ending")
    text = _whois_query(server, domain)
    for _key, value in CREATED_KEYS.findall(text):
        when = parse_date(value)
        if when:
            return when
    raise ValueError("WHOIS reply had no creation date")


def lookup(domain):
    """Returns (text, days or None, note). Never raises."""
    domain = (domain or "").strip().lower().rstrip(".")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return "Not available", None, "The domain name could not be encoded for lookup."
    if not DOMAIN_RE.match(domain):
        return "Not available", None, "Not a valid domain name."
    with _lock:
        hit = _cache.get(domain)
        if hit and time.time() - hit[0] < CACHE_SECONDS:
            return hit[1]
    attempts = [("RDAP", lambda: _rdap(f"https://rdap.org/domain/{domain}"))]
    if domain.rsplit(".", 1)[-1] in REGISTRY_RDAP:
        attempts.append(("registry RDAP", lambda: _rdap(REGISTRY_RDAP[domain.rsplit(".", 1)[-1]] + domain)))
    attempts.append(("WHOIS", lambda: _whois(domain)))
    errors = []
    for name, fn in attempts:
        try:
            when = fn()
            days = max(0, (datetime.now(timezone.utc) - when).days)
            out = (f"{when.strftime('%Y-%m-%d')} ({days} days ago)", days, f"via {name}" if name != "RDAP" else "")
            with _lock:
                _cache[domain] = (time.time(), out)
            return out
        except (requests.RequestException, OSError, ValueError) as exc:
            errors.append(f"{name}: {exc.__class__.__name__}")
    return "Not available", None, "All lookups failed (" + "; ".join(errors) + "). Check your internet connection or try later."

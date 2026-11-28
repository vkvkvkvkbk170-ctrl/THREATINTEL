"""SSRF protection: nothing on a private, loopback, link-local, metadata or reserved address is ever contacted.

Every host name is resolved and every resulting address is checked. Redirects are followed one hop at a time
and each hop is checked again. Bodies are never downloaded.
"""
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests
from flask import current_app

METADATA_IPS = {"169.254.169.254", "169.254.170.2", "100.100.100.200", "192.0.0.192", "fd00:ec2::254"}
BLOCKED_HOSTS = ("localhost", "localhost.localdomain", "ip6-localhost", "metadata.google.internal", "metadata")
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")


class SSRFError(ValueError):
    """kind is 'blocked' (forbidden address) or 'unresolved' (does not exist)."""

    def __init__(self, message, kind="blocked"):
        super().__init__(message)
        self.kind = kind


def blocked_reason(ip_text):
    """Returns why an address is forbidden, or None when it is a normal public address."""
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return f"{ip_text} is not a valid address"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if str(ip) in METADATA_IPS:
        return f"{ip} is a cloud metadata address"
    checks = (("loopback", ip.is_loopback), ("private", ip.is_private), ("link-local", ip.is_link_local),
              ("multicast", ip.is_multicast), ("reserved", ip.is_reserved), ("unspecified", ip.is_unspecified))
    for label, hit in checks:
        if hit:
            return f"{ip} is a {label} address"
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return f"{ip} is in the shared carrier-grade NAT range"
    return None


def resolve_public(host):
    """Resolves a host and returns its addresses. Raises SSRFError if any address is forbidden."""
    host = (host or "").strip().rstrip(".").lower()
    if not host:
        raise SSRFError("The URL has no host name.")
    if host in BLOCKED_HOSTS or host.endswith(BLOCKED_SUFFIXES):
        raise SSRFError(f"The host name '{host}' is internal and is blocked.")
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise SSRFError(f"'{host}' could not be resolved. The domain may not exist.", kind="unresolved")
    except (UnicodeError, OSError):
        raise SSRFError(f"'{host}' is not a valid host name.", kind="unresolved")
    ips = []
    for info in infos:
        ip = info[4][0].split("%")[0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise SSRFError(f"'{host}' has no address.", kind="unresolved")
    for ip in ips:
        reason = blocked_reason(ip)
        if reason:
            raise SSRFError(f"Blocked: {host} resolves to an internal address ({reason}).")
    return ips


def check_url(url):
    """Returns (parsed_url, ips) or raises SSRFError."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SSRFError("Only http:// and https:// URLs are allowed.")
    if parsed.username or parsed.password:
        raise SSRFError("URLs with a user name or password inside are not contacted.")
    return parsed, resolve_public(parsed.hostname)


def follow_redirects(url, max_hops=None, timeout=None):
    """Walks the redirect chain safely. Returns {"hops": [...], "final_url": str, "blocked": str, "error": str}."""
    cfg = current_app.config
    max_hops = max_hops if max_hops is not None else cfg.get("MAX_REDIRECTS", 5)
    timeout = (5, min(float(timeout or cfg.get("SCAN_TIMEOUT", 30)), 15))
    out = {"hops": [], "final_url": url, "blocked": "", "error": ""}
    current = url
    for _ in range(max_hops + 1):
        try:
            _p, ips = check_url(current)
        except SSRFError as exc:
            out["blocked"] = str(exc) if out["hops"] else ""
            if out["hops"]:
                out["blocked"] = "A redirect pointed to a forbidden destination: " + str(exc)
            else:
                out["error"] = str(exc)
            return out
        try:
            resp = requests.get(current, headers={"User-Agent": cfg.get("USER_AGENT", "THREATINTEL/1.0")}, timeout=timeout,
                                allow_redirects=False, stream=True)
        except requests.Timeout:
            out["error"] = "The site did not answer in time."
            return out
        except requests.RequestException as exc:
            out["error"] = f"Could not connect ({exc.__class__.__name__})."
            return out
        hop = {"url": current, "status": resp.status_code, "ip": ips[0], "server": resp.headers.get("Server", "")}
        location = resp.headers.get("Location", "")
        resp.close()                           # the body is never read
        out["hops"].append(hop)
        out["final_url"] = current
        if resp.status_code in (301, 302, 303, 307, 308) and location:
            current = urljoin(current, location)
            continue
        return out
    out["error"] = f"More than {max_hops} redirects. Stopped following."
    return out

"""Email Analyzer: reads a pasted email (headers + body) and looks for signs of phishing or a scam.

What it checks, with no network access except the optional reputation lookups:
  * SPF / DKIM / DMARC results written by the receiving mail server (Authentication-Results)
  * From, Reply-To and Return-Path mismatches, free-mail senders using a company or brand name
  * Links: hidden destinations (text says one site, link goes to another) and every URL heuristic from the URL Scanner
  * Attachments: risky file types, double extensions, SHA-256 hash lookup at VirusTotal
  * Scam wording: fees, referral/commission schemes, OTP/PIN requests, identity or bank details, moving to WhatsApp/Telegram

A clean result is NEVER reported as CLEAN. Passing SPF/DKIM/DMARC proves only that the domain approved the message,
not that the sender is who they claim to be, so the best possible verdict is UNKNOWN with a plain explanation.
"""
import hashlib
import re
from email import message_from_string, policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

from integrations import virustotal
from scanner.classification import indicator
from scanner.common import finish, new_result, url_engines
from scanner.url_scanner import BRANDS, domain_age, heuristics, registered_domain
from security.validation import ValidationError

MAX_CHARS = 400_000
FREE_MAIL = {"gmail.com", "googlemail.com", "yahoo.com", "yahoo.in", "yahoo.co.in", "outlook.com", "hotmail.com", "live.com", "msn.com",
             "proton.me", "protonmail.com", "icloud.com", "aol.com", "rediffmail.com", "mail.com", "gmx.com", "zoho.com"}
RISKY_EXT_HIGH = {"exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "msi", "jar", "lnk", "hta", "ps1", "apk", "com", "pif", "dll"}
RISKY_EXT_MED = {"docm", "xlsm", "pptm", "zip", "rar", "7z", "iso", "img", "html", "htm", "svg", "one"}
DOUBLE_EXT = re.compile(r"\.\w{1,5}\.(exe|scr|js|vbs|bat|cmd|lnk|hta|jar|msi)$", re.I)
URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)

# (regex, severity, message). Kept readable on purpose: add your own rules here.
PHRASES = [
    (r"(registration|processing|security|refundable|joining|verification|training|kit|deposit|activation|enrol?lment)\s+(fee|charge|amount|deposit)"
     r"|pay\s+(a\s+)?(small\s+)?(fee|amount|deposit)|(₹|rs\.?|inr|usd|\$)\s?\d[\d,]*\s*(only|as|to|for)\b",
     "high", "Asks for a payment or fee. Genuine programs and employers do not charge applicants."),
    (r"(send|share|provide|tell|give|reply with|enter)[^.\n]{0,40}\b(otp|one[- ]time (password|code)|pin|cvv|password|verification code|passcode)\b",
     "high", "Asks you to hand over an OTP, PIN or password."),
    (r"gift\s*card|bitcoin|\busdt\b|crypto(currency)?\s+(payment|wallet|transfer)",
     "high", "Mentions gift cards or cryptocurrency payment, a common scam payment method."),
    (r"\brefer(ral)?\b[^.\n]{0,60}\b(commission|earn|reward|bonus|friends|students)\b|\bcommission\b[^.\n]{0,40}\brefer",
     "medium", "Referral or commission scheme. The offer depends on you bringing in other people."),
    (r"aadhaar|aadhar|\bpan\s*(card|number|no)|bank\s+(account|details)|\bupi\s*(id|pin)|card\s+number|passport\s+(copy|number)",
     "medium", "Asks for identity or bank details."),
    (r"(contact|message|text|chat|join|reach)[^.\n]{0,40}\b(whatsapp|telegram|signal)\b",
     "medium", "Tries to move the conversation to WhatsApp or Telegram."),
    (r"guarantee[d]?\s+(job|placement|selection|income|returns?|admission)|100\s*%\s*(job|placement|guarantee|selection)|no\s+(interview|experience)\s+(is\s+)?(needed|required)",
     "medium", "Makes guarantees that real employers and programs do not make."),
    (r"(don'?t|do not)\s+(tell|share|inform|discuss)|keep\s+(this\s+)?(confidential|secret)",
     "medium", "Asks you to keep it secret."),
    (r"anydesk|teamviewer|quick\s*support|install\s+(this|the)\s+(app|apk)",
     "medium", "Asks you to install an app or remote-access tool."),
    (r"urgent(ly)?|immediately|within\s+\d+\s+(hours?|hrs?|minutes?)|last\s+chance|limited\s+(seats|slots|time|spots)|act\s+now|expires?\s+(today|soon)|hurry",
     "low", "Uses urgency or pressure."),
]
COMPILED = [(re.compile(p, re.I), sev, msg) for p, sev, msg in PHRASES]
AUTH = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy|bestguesspass|hardfail)", re.I)


class _Links(HTMLParser):
    """Collects (href, visible text) pairs from the HTML part."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._text).split())))
            self._href = None


def _domain_of(address):
    addr = parseaddr(address or "")[1].lower()
    return addr.rsplit("@", 1)[-1] if "@" in addr else ""


def _host(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _auth_results(msg):
    found = {}
    for header in ("Authentication-Results", "ARC-Authentication-Results", "Received-SPF"):
        for value in msg.get_all(header, []):
            text = str(value)
            for key, res in AUTH.findall(text):
                found.setdefault(key.lower(), res.lower())
            if header == "Received-SPF" and "spf" not in found:
                m = re.match(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)", text, re.I)
                if m:
                    found["spf"] = m.group(1).lower()
    return found


def _bodies(msg):
    text, html, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        ctype = part.get_content_type()
        try:
            if name:
                data = part.get_payload(decode=True) or b""
                attachments.append((str(name), data))
            elif ctype == "text/plain":
                text.append(part.get_content())
            elif ctype == "text/html":
                html.append(part.get_content())
        except (LookupError, ValueError, AttributeError):
            continue
    return "\n".join(text), "\n".join(html), attachments


def scan_email(raw):
    raw = raw.replace("\x00", "") if isinstance(raw, str) else ""
    if len(raw.strip()) < 20:
        raise ValidationError("Paste the full email source (Gmail: three dots, then Show original) or at least the message text.")
    if len(raw) > MAX_CHARS:
        raise ValidationError(f"The pasted text is too long ({len(raw):,} characters). The limit is {MAX_CHARS:,}.")
    has_headers = bool(re.match(r"\s*(?:[A-Za-z-]+:.*\n)+", raw[:3000])) and bool(re.search(r"(?im)^(from|received|subject|authentication-results):", raw[:6000]))
    msg = message_from_string(raw if has_headers else "Subject: (pasted text)\n\n" + raw, policy=policy.default)

    indicators, rows = [], []
    from_hdr = str(msg.get("From", "") or "")
    display, from_addr = parseaddr(from_hdr)
    from_dom = _domain_of(from_hdr)
    reply_dom = _domain_of(str(msg.get("Reply-To", "") or ""))
    path_dom = _domain_of(str(msg.get("Return-Path", "") or ""))
    subject = str(msg.get("Subject", "") or "")
    text, html, attachments = _bodies(msg)
    body = (text + "\n" + re.sub(r"<[^>]+>", " ", html)).strip() if (text or html) else ""
    if not body and not has_headers:
        body = raw
    reg_from = registered_domain(from_dom) if from_dom else ""

    # ---- sender and authentication
    rows += [["From", from_hdr or "not present"], ["Reply-To", str(msg.get("Reply-To", "") or "not present")],
             ["Return-Path", str(msg.get("Return-Path", "") or "not present")], ["Subject", subject[:200] or "not present"]]
    auth = _auth_results(msg)
    if has_headers:
        for key in ("spf", "dkim", "dmarc"):
            res = auth.get(key)
            rows.append([key.upper(), res or "not reported"])
            if res is None:
                indicators.append(indicator("low", f"No {key.upper()} result in the headers. The headers may be incomplete."))
            elif res not in ("pass", "bestguesspass"):
                indicators.append(indicator("high" if res in ("fail", "hardfail") else "medium", f"{key.upper()} result is '{res}'. The sender may be forged."))
    else:
        indicators.append(indicator("low", "Only the message text was pasted, so sender and SPF/DKIM/DMARC checks could not be made. Paste the full source for a stronger check."))

    if from_dom:
        if reg_from and reply_dom and registered_domain(reply_dom) != reg_from:
            indicators.append(indicator("medium", f"Replies go to a different domain ({reply_dom}) than the sender ({from_dom})."))
        if reg_from and path_dom and registered_domain(path_dom) != reg_from:
            indicators.append(indicator("low", f"The bounce address (Return-Path) is on {path_dom}, not {from_dom}. Normal for bulk mailers, suspicious otherwise."))
        shown = (display + " " + subject).lower()
        for b in BRANDS:
            if b in shown and b not in from_dom:
                indicators.append(indicator("high", f"The name or subject mentions '{b}' but the email comes from {from_dom}."))
                break
        else:
            if from_dom in FREE_MAIL and re.search(r"\b(hr|recruit|career|careers|team|support|program|official|admin|security)\b", (display + " " + subject).lower()):
                indicators.append(indicator("medium", f"Sent from a free address ({from_dom}) but presented as an organisation or team."))
        low_body = body[:5000].lower()
        if from_dom in FREE_MAIL:
            hit = next((b for b in BRANDS if b in low_body), None)
            if hit:
                indicators.append(indicator("high", f"The text refers to '{hit}' but was sent from a free address ({from_dom}). Real companies write from their own domain."))
    elif has_headers:
        indicators.append(indicator("medium", "No readable sender address."))

    # ---- sender domain age (RDAP, optional network)
    age_text = "not checked"
    if reg_from and reg_from not in FREE_MAIL:
        age_text, age_days, note = domain_age(reg_from)
        rows.append(["Sender domain registered", age_text + (f" - {note}" if note else "")])
        if age_days is not None and age_days < 30:
            indicators.append(indicator("high", f"The sender's domain was registered only {age_days} days ago."))
        elif age_days is not None and age_days < 180:
            indicators.append(indicator("low", f"The sender's domain is fairly new ({age_days} days old)."))

    # ---- links
    pairs = []
    parser = _Links()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: BLE001 - malformed HTML must never crash a scan
        pass
    pairs += parser.links
    urls = []
    for u in URL_RE.findall(text or body):
        urls.append(u.rstrip(".,;:!?"))
    for href, _t in pairs:
        if href.lower().startswith(("http://", "https://")):
            urls.append(href)
    urls = list(dict.fromkeys(urls))[:30]
    for href, label in pairs:
        shown = URL_RE.search(label)
        if shown and href.lower().startswith("http"):
            a, b = _host(shown.group(0)), _host(href)
            if a and b and registered_domain(a) != registered_domain(b):
                indicators.append(indicator("high", f"A link shows '{a}' but actually goes to '{b}'."))
                break
    seen, flagged = set(), 0
    for u in urls:
        host = _host(u)
        if not host or host in seen:
            continue
        seen.add(host)
        try:
            found = heuristics(u, urlparse(u), host)
        except ValueError:
            continue
        for ind in found:
            if ind["severity"] in ("high", "medium") and flagged < 12:
                indicators.append(indicator(ind["severity"], f"Link {host}: {ind['text']}"))
                flagged += 1
    rows.append(["Links found", str(len(urls))])
    link_rows = [[f"Link {i + 1}", u[:200]] for i, u in enumerate(urls[:15])]

    # ---- attachments
    att_rows, engines = [], []
    for i, (name, data) in enumerate(attachments[:10]):
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        sha = hashlib.sha256(data).hexdigest()
        att_rows.append([name[:120], f"{len(data):,} bytes, SHA-256 {sha}"])
        if DOUBLE_EXT.search(name):
            indicators.append(indicator("high", f"Attachment '{name[:60]}' hides a program behind a document-style name (double extension)."))
        elif ext in RISKY_EXT_HIGH:
            indicators.append(indicator("high", f"Attachment '{name[:60]}' is a program or script file (.{ext})."))
        elif ext in RISKY_EXT_MED:
            indicators.append(indicator("medium", f"Attachment '{name[:60]}' is a file type often used to carry malware (.{ext})."))
        if i < 2 and data:
            vt = virustotal.lookup_hash(sha)
            vt["detail"] = f"Attachment {name[:40]}: {vt['detail']}"
            engines.append(vt)

    # ---- scam wording
    scan_text = (subject + "\n" + body)[:60000]
    for rx, sev, msg_text in COMPILED:
        m = rx.search(scan_text)
        if m:
            snippet = " ".join(m.group(0).split())[:60]
            indicators.append(indicator(sev, f"{msg_text} (matched: \"{snippet}\")"))

    # ---- reputation of the first links
    if urls:
        engines += [dict(e, detail=f"{urls[0][:60]}: {e['detail']}") for e in url_engines(urls[0])]

    result = new_result("email", (subject or from_hdr or "Pasted email")[:300])
    rows.append(["Characters analysed", f"{len(raw):,}"])
    rows.append(["Scan timestamp", result["timestamp"] + " UTC"])
    result["sections"] = [{"title": "Email information", "rows": rows}]
    if link_rows:
        result["sections"].append({"title": "Links in the message (not opened)", "rows": link_rows})
    if att_rows:
        result["sections"].append({"title": "Attachments (not opened)", "rows": att_rows})
    result["_db"] = {}
    note = "Nothing was opened or downloaded. Passing authentication checks does not prove the sender is who they claim to be."
    out = finish(result, engines, indicators, note)
    if out["classification"] == "CLEAN":
        out["classification"] = "UNKNOWN"
        out["summary"] = ("No threat was found, but this tool cannot confirm that the email or sender is genuine. "
                          "Verify the offer through an official website you found yourself. " + note)
    return out

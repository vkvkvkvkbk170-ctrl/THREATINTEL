from scanner.email_scanner import scan_email
from tests.common import AppTestCase

SCAM = """From: "Google HR" <googlehr.team@gmail.com>
Reply-To: payments@quick-pay.top
Subject: Google Student Ambassador selection
Authentication-Results: mx.google.com; spf=softfail; dkim=none; dmarc=fail
Content-Type: text/html

<p>Congratulations! Pay a registration fee of Rs 500 within 24 hours. Contact us on WhatsApp.
Earn commission when you refer friends. Share your OTP to confirm.</p>
<a href="http://evil-login.top/verify">https://www.google.com/program</a>
"""
GOOD = """From: Alice <alice@example.org>
To: bob@example.org
Subject: Lunch
Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass

Are we still meeting at noon tomorrow? Bring the notes please.
"""


class EmailTests(AppTestCase):
    def test_scam_is_flagged(self):
        with self.app.app_context():
            r = scan_email(SCAM)
        self.assertEqual(r["classification"], "SUSPICIOUS")
        text = " ".join(i["text"] for i in r["indicators"])
        for needle in ("fee", "OTP", "WhatsApp", "actually goes to", "SPF", "DMARC", "Replies"):
            self.assertIn(needle, text)

    def test_clean_never_reported_clean(self):
        with self.app.app_context():
            r = scan_email(GOOD)
        self.assertNotEqual(r["classification"], "CLEAN")
        self.assertNotEqual(r["classification"], "MALICIOUS")

    def test_api_and_history(self):
        h = {"X-CSRFToken": self.csrf()}
        self.assertEqual(self.client.post("/api/scan/email", json={"email": "x"}, headers=h).status_code, 400)
        r = self.client.post("/api/scan/email", json={"email": SCAM}, headers=h)
        self.assertEqual(r.status_code, 200, r.data)
        sid = r.get_json()["scan_id"]
        self.assertEqual(self.client.get("/api/history?type=email").get_json()["total"], 1)
        self.assertTrue(self.client.get(f"/api/report/{sid}").data.startswith(b"%PDF"))


class DomainLookupTests(AppTestCase):
    def test_parse_dates(self):
        from utils.domain_lookup import parse_date
        for text in ("2020-05-17T10:00:00Z", "17-May-2020", "2020.05.17", "2020-05-17 10:00:00", "17-05-2020"):
            self.assertEqual(parse_date(text).year, 2020, text)
        self.assertIsNone(parse_date("not a date"))

    def test_fallback_to_whois(self):
        from unittest import mock
        from utils import domain_lookup as d
        d._cache.clear()
        with mock.patch.object(d, "_rdap", side_effect=ValueError("down")), \
             mock.patch.object(d, "_whois_query", side_effect=["refer: whois.example-registry.net\n", "Creation Date: 2015-03-01T00:00:00Z\n"]):
            text, days, note = d.lookup("fallback-test.example")
        self.assertGreater(days, 3000)
        self.assertIn("WHOIS", note)

    def test_all_fail_is_honest(self):
        from unittest import mock
        from utils import domain_lookup as d
        d._cache.clear()
        with mock.patch.object(d, "_rdap", side_effect=ValueError("down")), mock.patch.object(d, "_whois", side_effect=OSError("down")):
            text, days, note = d.lookup("alldown.example")
        self.assertIsNone(days)
        self.assertEqual(text, "Not available")
        self.assertEqual(d.lookup("bad domain!!")[2], "Not a valid domain name.")

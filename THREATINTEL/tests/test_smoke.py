import io
from tests.common import AppTestCase

PAGES = ["/", "/file-scanner", "/application-scanner", "/url-scanner", "/hash-scanner", "/email-analyzer",
         "/threat-intelligence", "/history", "/reports", "/settings", "/diagnostics"]


class Smoke(AppTestCase):
    def test_pages(self):
        for p in PAGES:
            r = self.client.get(p)
            self.assertEqual(r.status_code, 200, p)

    def test_apis(self):
        for p in ("/api/dashboard/stats", "/api/history", "/api/integrations"):
            self.assertEqual(self.client.get(p).status_code, 200, p)

    def test_post_needs_csrf(self):
        r = self.client.post("/api/scan/hash", json={"hash": "a" * 64})
        self.assertIn(r.status_code, (400, 403))

    def test_hash_and_file_flow(self):
        tok = self.csrf()
        h = {"X-CSRFToken": tok}
        r = self.client.post("/api/scan/hash", json={"hash": "zz"}, headers=h)
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/scan/file", headers=h,
                             data={"file": (io.BytesIO(b"hello world"), "a.txt")})
        self.assertEqual(r.status_code, 200, r.data)
        sid = r.get_json()["scan_id"]
        self.assertEqual(self.client.get(f"/api/scan/{sid}").status_code, 200)
        pdf = self.client.get(f"/api/report/{sid}")
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.data.startswith(b"%PDF"))
        self.assertEqual(self.client.get("/api/history/export").status_code, 200)

    def test_ssrf_blocked(self):
        tok = self.csrf()
        r = self.client.post("/api/scan/url", json={"url": "http://127.0.0.1:8080/"}, headers={"X-CSRFToken": tok})
        self.assertIn(r.status_code, (200, 400))
        self.assertNotIn(b"Traceback", r.data)
        if r.status_code == 200:
            self.assertNotEqual(r.get_json()["classification"], "CLEAN")

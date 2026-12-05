import io
import sqlite3
from tests.common import AppTestCase
from database.migrations import run_migrations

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

    def test_google_safe_browsing_removed(self):
        integrations = self.client.get("/api/integrations").get_json()
        self.assertNotIn("safe_browsing", {item["slug"] for item in integrations})
        headers = {"X-CSRFToken": self.csrf()}
        self.assertEqual(self.client.post("/api/integrations/safe_browsing/test", headers=headers).status_code, 404)
        self.assertNotIn(b"Google Safe Browsing", self.client.get("/threat-intelligence").data)

    def test_removed_engine_record_is_migrated(self):
        conn = sqlite3.connect(":memory:")
        conn.executescript("""
            CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
            INSERT INTO schema_version VALUES (2, '2026-01-01 00:00:00');
            CREATE TABLE api_integrations (
                provider TEXT PRIMARY KEY, display_name TEXT NOT NULL,
                connection_status TEXT NOT NULL DEFAULT 'NOT_CHECKED',
                last_check_at TEXT, last_success_at TEXT, last_error TEXT, updated_at TEXT NOT NULL
            );
            INSERT INTO api_integrations(provider, display_name, updated_at)
                VALUES ('safe_browsing', 'Google Safe Browsing', '2026-01-01 00:00:00');
            CREATE TABLE application_settings (
                setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL, updated_at TEXT NOT NULL
            );
        """)
        try:
            run_migrations(conn)
            providers = {row[0] for row in conn.execute("SELECT provider FROM api_integrations")}
            self.assertNotIn("safe_browsing", providers)
            self.assertIn("virustotal", providers)
        finally:
            conn.close()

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

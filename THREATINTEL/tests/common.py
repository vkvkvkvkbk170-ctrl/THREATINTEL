"""Helpers shared by the tests. Tests never use your real API keys and never touch your real database."""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app  # noqa: E402


class AppTestCase(unittest.TestCase):
    overrides = {}

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="threatintel_test_"))
        config = {
            "TESTING": True,
            "SECRET_KEY": "test-secret",
            "UPLOAD_DIR": self.tmp / "uploads",
            "REPORT_DIR": self.tmp / "reports",
            "DATA_DIR": self.tmp / "data",
            "DATABASE_PATH": str(self.tmp / "test.db"),
            "VT_API_KEY": "",
            "SAFE_BROWSING_API_KEY": "",
            "RATELIMIT_ENABLED": False,
        }
        config.update(self.overrides)
        self.app = create_app(config)
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def csrf(self):
        self.client.get("/")
        with self.client.session_transaction() as s:
            return s.get("csrf", "")

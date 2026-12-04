"""Automated security hardening tests for Step 6A (Phases 1-10)."""

import io
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.config import ROOT_DIR, settings
from backend.main import MAX_CSV_BYTES, app, validate_production_security


class TestSecurityHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client_ctx.__exit__(None, None, None)

    def test_security_headers_present_and_hsts_not_on_http(self) -> None:
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("referrer-policy"), "strict-origin-when-cross-origin")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")
        csp = res.headers.get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        # HSTS must not be forced on local HTTP
        self.assertIsNone(res.headers.get("strict-transport-security"))

    def test_cors_allows_trusted_origin_only(self) -> None:
        ok = self.client.options(
            "/api/health",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
            },
        )
        self.assertEqual(ok.headers.get("access-control-allow-origin"), "http://localhost:3000")

        evil = self.client.options(
            "/api/health",
            headers={
                "Origin": "https://evil.example.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        self.assertIsNone(evil.headers.get("access-control-allow-origin"))

    def test_unauthenticated_and_invalid_token_rejected(self) -> None:
        protected = [
            "/api/incidents",
            "/api/vulnerabilities",
            "/api/security-posture/overview",
            "/api/security-operations/overview",
            "/api/security-operations/report",
        ]
        with patch.object(settings, "soc_api_key", "hardened-test-key"):
            for path in protected:
                r401 = self.client.get(path)
                self.assertEqual(r401.status_code, 401, f"Expected 401 on {path}")
                r403 = self.client.get(path, headers={"X-API-Key": "wrong-token"})
                self.assertEqual(r403.status_code, 403, f"Expected 403 on {path}")
                r200 = self.client.get(path, headers={"X-API-Key": "hardened-test-key"})
                self.assertEqual(r200.status_code, 200, f"Expected 200 on {path}")

    def test_sql_injection_attempts_safe(self) -> None:
        sqli_payloads = ["' OR 1=1 --", "'; DROP TABLE historical_sessions; --", "\" UNION SELECT * FROM users --"]
        for payload in sqli_payloads:
            r1 = self.client.get("/api/sessions", params={"search": payload})
            self.assertEqual(r1.status_code, 200)
            r2 = self.client.get("/api/incidents", params={"search": payload})
            self.assertEqual(r2.status_code, 200)
            r3 = self.client.get("/api/security-posture/risks", params={"search": payload})
            self.assertEqual(r3.status_code, 200)
            r4 = self.client.get("/api/security-operations/alerts", params={"search": payload})
            self.assertEqual(r4.status_code, 200)

    def test_file_upload_security_path_traversal_null_bytes_oversized(self) -> None:
        # Path traversal filename
        trav = self.client.post(
            "/api/predict/csv",
            files={"file": ("../../etc/passwd.csv", b"session_id\n1\n", "text/csv")},
        )
        self.assertEqual(trav.status_code, 400)
        self.assertIn("Invalid filename", trav.json()["detail"])

        # Invalid extension
        bad_ext = self.client.post(
            "/api/predict/csv",
            files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
        )
        self.assertEqual(bad_ext.status_code, 400)

        # Null byte content
        null_csv = self.client.post(
            "/api/predict/csv",
            files={"file": ("valid.csv", b"session_id\x00,col\n1,2\n", "text/csv")},
        )
        self.assertEqual(null_csv.status_code, 400)

        # Oversized CSV
        big_bytes = b"a" * (MAX_CSV_BYTES + 10)
        oversized = self.client.post(
            "/api/predict/csv",
            files={"file": ("big.csv", big_bytes, "text/csv")},
        )
        self.assertEqual(oversized.status_code, 413)

    def test_secret_management_env_example_and_status_endpoints(self) -> None:
        env_example = Path(ROOT_DIR / ".env.example").read_text(encoding="utf-8")
        self.assertNotIn("AQ.Ab8RN6", env_example)
        self.assertIn("GEMINI_API_KEY=your-gemini-api-key-here", env_example)

        ai_status = self.client.get("/api/ai/status").json()
        self.assertNotIn("gemini_api_key", ai_status)
        ti_status = self.client.get("/api/threat-intel/status").json()
        self.assertNotIn("virustotal_api_key", ti_status)
        self.assertNotIn("abuseipdb_api_key", ti_status)

    def test_xss_payload_stored_as_plain_json_not_executed(self) -> None:
        xss_title = "<script>alert('xss')</script>"
        res = self.client.post(
            "/api/incidents",
            json={
                "title": xss_title,
                "description": "XSS handling verification payload <img src=x onerror=alert(1)>",
                "category": "manual",
                "severity": "low",
            },
        )
        self.assertEqual(res.status_code, 201)
        inc_id = res.json()["incident_id"]
        self.assertEqual(res.headers.get("content-type"), "application/json")
        self.assertEqual(res.json()["title"], xss_title)

        # Clean up test incident
        from sqlalchemy import delete
        from backend.db import SessionLocal
        from backend.models import IncidentTimelineEvent, SecurityIncident

        db = SessionLocal()
        try:
            db.execute(delete(IncidentTimelineEvent).where(IncidentTimelineEvent.incident_id == inc_id))
            db.execute(delete(SecurityIncident).where(SecurityIncident.incident_id == inc_id))
            db.commit()
        finally:
            db.close()

    def test_production_startup_refuses_missing_or_weak_auth_secret(self) -> None:
        with patch.object(settings, "app_env", "production"), patch.object(settings, "soc_api_key", None):
            with self.assertRaises(RuntimeError):
                validate_production_security()
            res = self.client.get("/api/incidents")
            self.assertEqual(res.status_code, 503)

        with patch.object(settings, "app_env", "production"), patch.object(settings, "soc_api_key", "short"):
            with self.assertRaises(RuntimeError):
                validate_production_security()

        with patch.object(settings, "app_env", "production"), patch.object(settings, "soc_api_key", "strong-production-secret-12345"):
            validate_production_security()


if __name__ == "__main__":
    unittest.main()

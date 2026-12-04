"""Comprehensive mocked & integration tests for Threat Intelligence (Step 5C)."""

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.config import settings
from backend.db import SessionLocal
from backend.main import app, threat_intel_limiter
from backend.models import ThreatIntelCache
from backend.services import threat_intel_service as tis

VALID_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
VALID_MD5 = "d41d8cd98f00b204e9800998ecf8427e"


def _clear_ti_cache() -> None:
    db = SessionLocal()
    try:
        db.execute(delete(ThreatIntelCache))
        db.commit()
    finally:
        db.close()


class TestThreatIntelligence(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()
        _clear_ti_cache()

    @classmethod
    def tearDownClass(cls) -> None:
        _clear_ti_cache()
        cls.client_ctx.__exit__(None, None, None)

    def setUp(self) -> None:
        _clear_ti_cache()
        threat_intel_limiter._hits.clear()

    def test_status_endpoint_never_leaks_keys(self) -> None:
        with patch.object(settings, "virustotal_api_key", "super-secret-vt-key"), \
             patch.object(settings, "abuseipdb_api_key", ""):
            r = self.client.get("/api/threat-intel/status")
            self.assertEqual(r.status_code, 200)
            body = r.json()
            self.assertTrue(body["providers"]["virustotal"]["configured"])
            self.assertFalse(body["providers"]["abuseipdb"]["configured"])
            self.assertNotIn("super-secret-vt-key", r.text)

    def test_missing_api_credentials_never_marked_clean(self) -> None:
        with patch.object(settings, "virustotal_api_key", ""), \
             patch.object(settings, "abuseipdb_api_key", ""):
            r = self.client.get("/api/threat-intel/ip/8.8.8.8")
            self.assertEqual(r.status_code, 200)
            results = r.json()["results"]
            self.assertEqual(len(results), 2)
            for item in results:
                self.assertEqual(item["provider_status"], "unconfigured")
                self.assertEqual(item["verdict"], "unknown")

    def test_invalid_indicators_rejected(self) -> None:
        for bad_ip in ("127.0.0.1", "192.168.1.10", "10.0.0.1", "not_an_ip"):
            self.assertEqual(self.client.get(f"/api/threat-intel/ip/{bad_ip}").status_code, 400)
        for bad_dom in ("invalid", "evil.com:8080", "127.0.0.1"):
            self.assertEqual(self.client.get(f"/api/threat-intel/domain/{bad_dom}").status_code, 400)
        for bad_hash in ("abc", "z" * 32, "12345"):
            self.assertEqual(self.client.get(f"/api/threat-intel/hash/{bad_hash}").status_code, 400)

    def test_mocked_clean_malicious_unknown_timeout_ratelimit_and_cache(self) -> None:
        calls = {"vt": 0, "ab": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "virustotal.com" in url:
                calls["vt"] += 1
                if "timeout.test" in url:
                    raise httpx.ReadTimeout("timeout", request=request)
                if "ratelimit.test" in url:
                    return httpx.Response(429, json={"error": {"message": "rate limit"}})
                if "unknown.test" in url:
                    return httpx.Response(404, json={"error": {"message": "not found"}})
                if "1.2.3.4" in url or VALID_SHA256 in url:
                    return httpx.Response(200, json={
                        "data": {"attributes": {
                            "reputation": -50,
                            "last_analysis_stats": {"malicious": 10, "suspicious": 1, "harmless": 50, "undetected": 5},
                            "country": "US",
                        }}
                    })
                return httpx.Response(200, json={
                    "data": {"attributes": {
                        "reputation": 90,
                        "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 10},
                    }}
                })
            if "abuseipdb.com" in url:
                calls["ab"] += 1
                if "1.2.3.4" in url:
                    return httpx.Response(200, json={"data": {"abuseConfidenceScore": 92, "totalReports": 30}})
                return httpx.Response(200, json={"data": {"abuseConfidenceScore": 0, "totalReports": 0}})
            return httpx.Response(404)

        transport = httpx.MockTransport(handler)
        orig_client = httpx.AsyncClient

        def patched_client(*args, **kwargs):
            kwargs["transport"] = transport
            return orig_client(*args, **kwargs)

        with patch.object(settings, "virustotal_api_key", "mock-vt"), \
             patch.object(settings, "abuseipdb_api_key", "mock-ab"), \
             patch.object(tis.httpx, "AsyncClient", side_effect=patched_client):

            # 1. Clean IP (cache miss)
            r_clean = self.client.get("/api/threat-intel/ip/8.8.8.8")
            self.assertEqual(r_clean.status_code, 200)
            self.assertEqual(r_clean.json()["results"][0]["verdict"], "clean")
            self.assertFalse(r_clean.json()["results"][0]["cached"])

            # 2. Cache hit on repeat
            prev_vt, prev_ab = calls["vt"], calls["ab"]
            r_hit = self.client.get("/api/threat-intel/ip/8.8.8.8")
            self.assertEqual(r_hit.status_code, 200)
            self.assertTrue(r_hit.json()["results"][0]["cached"])
            self.assertEqual((calls["vt"], calls["ab"]), (prev_vt, prev_ab))

            # 3. Cache expiry triggers fresh lookup
            db = SessionLocal()
            try:
                rows = db.query(ThreatIntelCache).filter(ThreatIntelCache.indicator == "8.8.8.8").all()
                for row in rows:
                    row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
                db.commit()
            finally:
                db.close()

            r_exp = self.client.get("/api/threat-intel/ip/8.8.8.8")
            self.assertEqual(r_exp.status_code, 200)
            self.assertFalse(r_exp.json()["results"][0]["cached"])
            self.assertGreater(calls["vt"], prev_vt)

            # 4. Malicious IP & Hash (SHA256 & MD5)
            r_mal = self.client.get("/api/threat-intel/ip/1.2.3.4")
            self.assertEqual(r_mal.json()["results"][0]["verdict"], "malicious")
            self.assertEqual(r_mal.json()["results"][1]["verdict"], "malicious")

            r_sha = self.client.get(f"/api/threat-intel/hash/{VALID_SHA256}")
            self.assertEqual(r_sha.json()["results"][0]["verdict"], "malicious")
            r_md5 = self.client.get(f"/api/threat-intel/hash/{VALID_MD5}")
            self.assertEqual(r_md5.json()["results"][0]["verdict"], "clean")

            # 5. Unknown IOC (404 from provider)
            r_unk = self.client.get("/api/threat-intel/domain/unknown.test")
            self.assertEqual(r_unk.json()["results"][0]["provider_status"], "not_found")
            self.assertEqual(r_unk.json()["results"][0]["verdict"], "unknown")

            # 6. Provider timeout & rate limit
            r_to = self.client.get("/api/threat-intel/domain/timeout.test")
            self.assertEqual(r_to.json()["results"][0]["provider_status"], "timeout")
            self.assertEqual(r_to.json()["results"][0]["verdict"], "unknown")

            r_rl = self.client.get("/api/threat-intel/domain/ratelimit.test")
            self.assertEqual(r_rl.json()["results"][0]["provider_status"], "rate_limited")
            self.assertEqual(r_rl.json()["results"][0]["verdict"], "unknown")

            # 7. History endpoint returns cached lookups
            r_hist = self.client.get("/api/threat-intel/history?limit=10")
            self.assertEqual(r_hist.status_code, 200)
            self.assertGreaterEqual(len(r_hist.json()), 1)

    def test_endpoint_rate_limiter_enforces_429(self) -> None:
        orig_max = threat_intel_limiter.max_requests
        threat_intel_limiter.max_requests = 2
        try:
            self.assertEqual(self.client.get("/api/threat-intel/domain/a.example.com").status_code, 200)
            self.assertEqual(self.client.get("/api/threat-intel/domain/b.example.com").status_code, 200)
            self.assertEqual(self.client.get("/api/threat-intel/domain/c.example.com").status_code, 429)
        finally:
            threat_intel_limiter.max_requests = orig_max
            threat_intel_limiter._hits.clear()


if __name__ == "__main__":
    unittest.main()

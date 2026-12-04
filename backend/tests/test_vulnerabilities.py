"""Comprehensive tests for Step 5H – Vulnerability Assessment Module."""

import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.config import settings
from backend.db import SessionLocal
from backend.main import app
from backend.models import (
    AssetInventory,
    NVDCache,
    VulnerabilityFinding,
    VulnerabilityHistory,
    VulnerabilityNote,
    VulnerabilityScan,
)
from backend.schemas import VulnerabilityExplainPayload
from backend.services import vulnerability_service as vs


def _clear_vuln_tables() -> None:
    db = SessionLocal()
    try:
        db.execute(delete(VulnerabilityHistory))
        db.execute(delete(VulnerabilityNote))
        db.execute(delete(VulnerabilityFinding))
        db.execute(delete(VulnerabilityScan))
        db.execute(delete(AssetInventory))
        db.execute(delete(NVDCache))
        db.commit()
    finally:
        db.close()


def _fake_nvd_payload(cve_id: str = "CVE-2024-9999", score: float = 9.8, exploit: bool = True) -> dict:
    refs = [{"url": "https://nvd.nist.gov/vuln/detail/" + cve_id, "tags": ["Vendor Advisory"]}]
    if exploit:
        refs[0]["tags"].append("Exploit")
    return {
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "published": "2024-03-29T10:00:00.000",
                    "descriptions": [{"lang": "en", "value": f"Synthetic test vulnerability {cve_id} in OpenSSL."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": score,
                                    "attackVector": "NETWORK",
                                    "attackComplexity": "LOW",
                                    "privilegesRequired": "NONE",
                                    "userInteraction": "NONE",
                                    "confidentialityImpact": "HIGH",
                                    "integrityImpact": "HIGH",
                                    "availabilityImpact": "HIGH",
                                }
                            }
                        ]
                    },
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                                            "versionStartIncluding": "3.0.0",
                                            "versionEndExcluding": "3.0.14",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                    "references": refs,
                }
            }
        ],
    }


class TestVulnerabilityAssessment(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        _clear_vuln_tables()
        cls.client_ctx.__exit__(None, None, None)

    def setUp(self) -> None:
        _clear_vuln_tables()

    def test_cvss_classification_and_priority(self) -> None:
        self.assertEqual(vs.classify_cvss_severity(9.8), "Critical")
        self.assertEqual(vs.classify_cvss_severity(7.5), "High")
        self.assertEqual(vs.classify_cvss_severity(5.0), "Medium")
        self.assertEqual(vs.classify_cvss_severity(2.1), "Low")
        self.assertEqual(vs.classify_cvss_severity(0.0), "None")
        self.assertEqual(vs.classify_cvss_severity(None), "Unknown")

        score_high, exp_high = vs.compute_priority(9.8, True, "critical", "public", True)
        score_low, exp_low = vs.compute_priority(3.1, False, "low", "internal", False)
        self.assertGreater(score_high, score_low)
        self.assertIn("Verified exploit evidence", exp_high)
        self.assertIn("No verified exploit evidence", exp_low)

    def test_asset_registration_local_discovery_and_scan(self) -> None:
        reg = self.client.post(
            "/api/vulnerabilities/assets",
            json={
                "name": "Edge TLS Gateway",
                "software_name": "openssl",
                "software_version": "3.0.11",
                "asset_type": "server",
                "criticality": "critical",
                "exposure": "public",
            },
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        asset_id = reg.json()["asset_id"]

        disc = self.client.post("/api/vulnerabilities/assets/discover-local")
        self.assertEqual(disc.status_code, 200)
        self.assertGreaterEqual(len(disc.json()), 1)

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = _fake_nvd_payload("CVE-2024-9999", 9.8, True)

        with patch("backend.services.vulnerability_service.httpx.AsyncClient.get", new=AsyncMock(return_value=mock_resp)):
            scan = self.client.post("/api/vulnerabilities/scans", json={"asset_ids": [asset_id]})
        self.assertEqual(scan.status_code, 201, scan.text)
        self.assertEqual(scan.json()["status"], "Completed")
        self.assertEqual(scan.json()["vulns_found"], 1)

        # Re-scanning same asset/CVE should not create duplicates
        with patch("backend.services.vulnerability_service.httpx.AsyncClient.get", new=AsyncMock(return_value=mock_resp)):
            scan2 = self.client.post("/api/vulnerabilities/scans", json={"asset_ids": [asset_id]})
        self.assertEqual(scan2.json()["vulns_found"], 0)

        listed = self.client.get("/api/vulnerabilities?severity=Critical")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()["total"], 1)
        finding = listed.json()["items"][0]
        self.assertEqual(finding["cve_id"], "CVE-2024-9999")
        self.assertEqual(finding["cvss_score"], 9.8)
        self.assertTrue(finding["exploit_available"])

    def test_nvd_search_caching_and_error_handling(self) -> None:
        bad = self.client.get("/api/vulnerabilities/nvd/search?cve_id=INVALID")
        self.assertEqual(bad.status_code, 200)
        self.assertEqual(bad.json()["source"], "error")

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = _fake_nvd_payload("CVE-2024-3094", 10.0, False)

        with patch("backend.services.vulnerability_service.httpx.AsyncClient.get", new=AsyncMock(return_value=mock_resp)):
            live = self.client.get("/api/vulnerabilities/nvd/search?cve_id=CVE-2024-3094")
        self.assertEqual(live.status_code, 200)
        self.assertEqual(live.json()["source"], "nvd_live")
        self.assertEqual(live.json()["items"][0]["severity"], "Critical")

        # Second call hits TTL cache
        cached = self.client.get("/api/vulnerabilities/nvd/search?cve_id=CVE-2024-3094")
        self.assertEqual(cached.json()["source"], "nvd_cache")

        # Rate limit & timeout handling
        rl_resp = MagicMock()
        rl_resp.status_code = 429
        with patch("backend.services.vulnerability_service.httpx.AsyncClient.get", new=AsyncMock(return_value=rl_resp)):
            rl = self.client.get("/api/vulnerabilities/nvd/search?keyword=nginx")
        self.assertEqual(rl.json()["source"], "rate_limited")

        with patch(
            "backend.services.vulnerability_service.httpx.AsyncClient.get",
            new=AsyncMock(side_effect=httpx.TimeoutException("timed out")),
        ):
            to = self.client.get("/api/vulnerabilities/nvd/search?keyword=curl")
        self.assertEqual(to.json()["source"], "timeout")

    def test_remediation_notes_history_gemini_pdf_and_auth(self) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = _fake_nvd_payload("CVE-2024-5555", 7.8, False)

        with patch("backend.services.vulnerability_service.httpx.AsyncClient.get", new=AsyncMock(return_value=mock_resp)):
            self.client.post("/api/vulnerabilities/scans", json={"cve_id": "CVE-2024-5555"})

        vuln_id = self.client.get("/api/vulnerabilities").json()["items"][0]["vuln_id"]

        upd = self.client.patch(
            f"/api/vulnerabilities/{vuln_id}",
            json={"status": "In Progress", "assigned_to": "SecOps-1", "actor": "Lead"},
        )
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["status"], "In Progress")
        self.assertEqual(upd.json()["assigned_to"], "SecOps-1")

        note = self.client.post(
            f"/api/vulnerabilities/{vuln_id}/notes",
            json={"author": "SecOps-1", "content": "Scheduled patch window."},
        )
        self.assertEqual(note.status_code, 201)
        self.assertEqual(len(note.json()["notes"]), 1)
        self.assertGreaterEqual(len(note.json()["history"]), 3)

        fake_exp = VulnerabilityExplainPayload(
            vulnerability_summary="Advisory summary for CVE-2024-5555.",
            risk_context="High severity local/network impact.",
            remediation_steps=["Upgrade package to patched release.", "Verify service restart."],
            upgrade_guidance="Upgrade beyond <3.0.14.",
            verification_steps=["Re-run vulnerability scan."],
            ai_disclaimer="Advisory only.",
        )

        async def _fake_run(_p: str, _s):
            return fake_exp, "gemini-2.5-flash", "ok", None

        with patch.object(vs, "_run_gemini_structured", side_effect=_fake_run):
            exp = self.client.post(f"/api/vulnerabilities/{vuln_id}/explain")
        self.assertEqual(exp.status_code, 200)
        self.assertEqual(exp.json()["request_status"], "ok")

        pdf = self.client.get("/api/vulnerabilities/report")
        self.assertEqual(pdf.status_code, 200)
        self.assertEqual(pdf.headers.get("content-type"), "application/pdf")
        self.assertTrue(pdf.content.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", pdf.content[-64:])

        stats = self.client.get("/api/vulnerabilities/statistics")
        self.assertEqual(stats.status_code, 200)
        self.assertEqual(stats.json()["total_vulnerabilities"], 1)
        self.assertEqual(stats.json()["high_count"], 1)

        with patch.object(settings, "soc_api_key", "soc-secret"):
            self.assertEqual(self.client.get("/api/vulnerabilities").status_code, 401)
            self.assertEqual(self.client.get("/api/vulnerabilities", headers={"X-API-Key": "bad"}).status_code, 403)
            self.assertEqual(self.client.get("/api/vulnerabilities", headers={"X-API-Key": "soc-secret"}).status_code, 200)


if __name__ == "__main__":
    unittest.main()

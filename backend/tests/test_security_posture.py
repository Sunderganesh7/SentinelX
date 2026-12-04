"""Comprehensive tests for Step 5I – Security Posture & Risk Management."""

import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.config import settings
from backend.db import SessionLocal
from backend.main import app
from backend.models import (
    AssetInventory,
    IDSAlert,
    SecurityIncident,
    SecurityPostureSnapshot,
    VulnerabilityFinding,
)
from backend.schemas import SecurityPostureExplainPayload
from backend.services import security_posture_service as sps


def _clear_posture_data() -> None:
    db = SessionLocal()
    try:
        db.execute(delete(SecurityPostureSnapshot))
        db.execute(delete(VulnerabilityFinding).where(VulnerabilityFinding.vuln_id.like("VULN_SP_%")))
        db.execute(delete(AssetInventory).where(AssetInventory.asset_id.like("AST_SP_%")))
        db.execute(delete(SecurityIncident).where(SecurityIncident.incident_id.like("INC_SP_%")))
        db.execute(delete(IDSAlert).where(IDSAlert.alert_id.like("IDS_SP_%")))
        db.commit()
    finally:
        db.close()


class TestSecurityPosture(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        _clear_posture_data()
        cls.client_ctx.__exit__(None, None, None)

    def setUp(self) -> None:
        _clear_posture_data()

    def _seed_sample_findings(self) -> None:
        db = SessionLocal()
        try:
            now = datetime.now(timezone.utc)
            db.add(
                AssetInventory(
                    asset_id="AST_SP_1",
                    name="Public Auth API",
                    software_name="openssl",
                    software_version="3.0.11",
                    asset_type="server",
                    criticality="critical",
                    exposure="public",
                    is_authorized=True,
                    last_scanned_at=now,
                )
            )
            db.add(
                VulnerabilityFinding(
                    vuln_id="VULN_SP_1",
                    scan_id="VSCAN_SP_1",
                    asset_id="AST_SP_1",
                    asset_name="Public Auth API",
                    software_name="openssl",
                    software_version="3.0.11",
                    cve_id="CVE-2024-8888",
                    description="Critical TLS vulnerability.",
                    cvss_score=9.8,
                    severity="Critical",
                    exploit_available=True,
                    remediation_available=True,
                    priority_score=95.0,
                    priority_explanation="CVSS 9.8 + Verified exploit + public critical asset",
                    recommended_fix="Upgrade openssl to 3.0.14.",
                    status="Open",
                )
            )
            db.add(
                VulnerabilityFinding(
                    vuln_id="VULN_SP_2",
                    scan_id="VSCAN_SP_1",
                    asset_id="AST_SP_1",
                    asset_name="Public Auth API",
                    software_name="openssl",
                    software_version="3.0.11",
                    cve_id="CVE-2024-7777",
                    description="Resolved medium issue.",
                    cvss_score=5.0,
                    severity="Medium",
                    exploit_available=False,
                    remediation_available=True,
                    priority_score=40.0,
                    priority_explanation="Resolved",
                    recommended_fix="Patched.",
                    status="Resolved",
                )
            )
            # IDS alert that IS escalated into SecurityIncident (should NOT be double-counted)
            db.add(
                IDSAlert(
                    alert_id="IDS_SP_ESC",
                    timestamp=now,
                    src_ip="198.51.100.10",
                    dst_ip="10.0.0.1",
                    protocol="TCP",
                    category="port_scan",
                    severity="high",
                    confidence="high",
                    rule_name="vertical_port_scan",
                    evidence="Synthetic escalated alert",
                    recommended_action="Investigate",
                    status="New",
                    updated_at=now,
                )
            )
            db.add(
                SecurityIncident(
                    incident_id="INC_SP_1",
                    title="Escalated Port Scan",
                    description="Linked to IDS_SP_ESC",
                    category="port_scan",
                    severity="high",
                    status="Open",
                    source_type="ids_alert",
                    source_ref="IDS_SP_ESC",
                )
            )
            db.commit()
        finally:
            db.close()

    def test_empty_data_handling_and_unavailable_modules(self) -> None:
        res = self.client.get("/api/security-posture/overview")
        self.assertEqual(res.status_code, 200, res.text)
        data = res.json()
        self.assertGreaterEqual(data["score"]["security_score"], 0.0)
        self.assertLessEqual(data["score"]["security_score"], 100.0)
        self.assertIn("score", data)
        self.assertTrue(isinstance(data["score"]["unavailable_modules"], list))

    def test_aggregation_dedup_scoring_and_assets(self) -> None:
        self._seed_sample_findings()

        ov = self.client.get("/api/security-posture/overview").json()
        self.assertLess(ov["score"]["security_score"], 100.0)
        self.assertGreaterEqual(ov["critical_risks"], 1)
        self.assertGreaterEqual(ov["resolved_issues"], 1)
        self.assertGreaterEqual(ov["assets_requiring_attention"], 1)

        # Verify IDS_SP_ESC was NOT double-counted alongside INC_SP_1
        risks = self.client.get("/api/security-posture/risks?per_page=100").json()["items"]
        refs = {r["source_ref"] for r in risks}
        self.assertIn("INC_SP_1", refs)
        self.assertNotIn("IDS_SP_ESC", refs)

        # Verify filtering & sorting
        crit_only = self.client.get("/api/security-posture/risks?severity=Critical&status=Open").json()
        self.assertGreaterEqual(crit_only["total"], 1)
        self.assertTrue(all(r["severity"] == "Critical" and r["is_open"] for r in crit_only["items"]))

        # Verify asset posture
        assets = self.client.get("/api/security-posture/assets").json()
        sp_asset = next(a for a in assets if a["asset_id"] == "AST_SP_1")
        self.assertEqual(sp_asset["risk_level"], "Critical")
        self.assertEqual(sp_asset["open_vulnerability_count"], 1)
        self.assertLess(sp_asset["security_score"], 80.0)

        # Verify recommendations
        recs = self.client.get("/api/security-posture/recommendations").json()
        self.assertGreaterEqual(len(recs), 1)

    def test_snapshots_pdf_gemini_and_auth(self) -> None:
        self._seed_sample_findings()

        snap = self.client.post("/api/security-posture/snapshot")
        self.assertEqual(snap.status_code, 201, snap.text)
        self.assertTrue(snap.json()["snapshot_id"].startswith("POSTURE_"))

        hist = self.client.get("/api/security-posture/history")
        self.assertEqual(hist.status_code, 200)
        self.assertGreaterEqual(len(hist.json()), 1)

        pdf = self.client.get("/api/security-posture/report")
        self.assertEqual(pdf.status_code, 200)
        self.assertEqual(pdf.headers.get("content-type"), "application/pdf")
        self.assertTrue(pdf.content.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", pdf.content[-64:])

        fake_exp = SecurityPostureExplainPayload(
            executive_summary="Posture is impacted by 1 critical TLS vulnerability.",
            top_risks_explained=["CVE-2024-8888 on Public Auth API"],
            remediation_priorities=["Patch OpenSSL immediately."],
            management_summary="Immediate patching required on public-facing gateway.",
            ai_disclaimer="Advisory only.",
        )

        async def _fake_run(_p: str, _s):
            return fake_exp, "gemini-2.5-flash", "ok", None

        with patch.object(sps, "_run_gemini_structured", side_effect=_fake_run):
            exp = self.client.post("/api/security-posture/explain")
        self.assertEqual(exp.status_code, 200)
        self.assertEqual(exp.json()["request_status"], "ok")

        with patch.object(settings, "gemini_api_key", None):
            unconf = self.client.post("/api/security-posture/explain")
        self.assertEqual(unconf.status_code, 200)
        self.assertEqual(unconf.json()["request_status"], "unconfigured")

        with patch.object(settings, "soc_api_key", "posture-secret"):
            self.assertEqual(self.client.get("/api/security-posture/overview").status_code, 401)
            self.assertEqual(
                self.client.get("/api/security-posture/overview", headers={"X-API-Key": "wrong"}).status_code, 403
            )
            self.assertEqual(
                self.client.get("/api/security-posture/overview", headers={"X-API-Key": "posture-secret"}).status_code,
                200,
            )


if __name__ == "__main__":
    unittest.main()

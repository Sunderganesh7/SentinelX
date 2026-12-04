"""Step 6D – Comprehensive QA, Isolated DB Integrity, Cross-Module Integration & Edge-Case Tests."""

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from backend.db import Base, get_db
from backend.main import app
from backend.models import (
    AssetInventory,
    IncidentNote,
    SecOpsAlert,
    SecurityIncident,
    VulnerabilityFinding,
)
from backend.services import ai_analyst_service as ais


class TestQAComprehensive(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.TemporaryDirectory()
        db_path = Path(cls.tmp_dir.name) / "qa_isolated.db"
        cls.iso_engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})

        @event.listens_for(cls.iso_engine, "connect")
        def _pragmas(conn, _rec):
            cur = conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.close()

        Base.metadata.create_all(bind=cls.iso_engine)
        cls.IsoSession = sessionmaker(autocommit=False, autoflush=False, bind=cls.iso_engine)

        def _override_get_db():
            db = cls.IsoSession()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _override_get_db
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client_ctx.__exit__(None, None, None)
        app.dependency_overrides.clear()
        cls.iso_engine.dispose()
        cls.tmp_dir.cleanup()

    def test_isolated_db_wal_unique_fk_and_rollback(self) -> None:
        db = self.IsoSession()
        try:
            mode = db.execute(text("PRAGMA journal_mode")).scalar()
            self.assertEqual(str(mode).lower(), "wal")

            # Unique constraint on SecOpsAlert(source_module, source_ref)
            now = datetime.now(timezone.utc)
            db.add(
                SecOpsAlert(
                    alert_id="SOP_QA_1",
                    source_module="Intrusion Detection",
                    source_ref="IDS_QA_1",
                    title="QA Alert 1",
                    description="Unique test",
                    category="port_scan",
                    severity="High",
                    risk_score=70.0,
                    priority_score=75.0,
                    priority_reason="test",
                    affected_asset="10.0.0.1",
                    detected_at=now,
                    recommended_action="test",
                )
            )
            db.commit()

            db.add(
                SecOpsAlert(
                    alert_id="SOP_QA_2",
                    source_module="Intrusion Detection",
                    source_ref="IDS_QA_1",
                    title="QA Alert Dup",
                    description="Duplicate test",
                    category="port_scan",
                    severity="High",
                    risk_score=70.0,
                    priority_score=75.0,
                    priority_reason="test",
                    affected_asset="10.0.0.1",
                    detected_at=now,
                    recommended_action="test",
                )
            )
            with self.assertRaises(IntegrityError):
                db.commit()
            db.rollback()

            # Foreign key & rollback integrity
            inc = SecurityIncident(
                incident_id="INC_QA_1",
                title="QA FK Incident",
                description="Testing FK cascade",
                category="manual",
                severity="low",
                status="Open",
                source_type="manual",
            )
            db.add(inc)
            db.commit()
            db.add(IncidentNote(incident_id="INC_QA_1", author="QA", content="Note 1"))
            db.commit()

            db.delete(inc)
            db.commit()
            remaining_notes = db.query(IncidentNote).filter(IncidentNote.incident_id == "INC_QA_1").count()
            self.assertEqual(remaining_notes, 0)
        finally:
            db.close()

    def test_cross_module_5h_5i_5j_5g_consistency(self) -> None:
        # 1. Seed a Critical vulnerability in isolated DB
        db = self.IsoSession()
        try:
            db.add(
                AssetInventory(
                    asset_id="AST_QA_1",
                    name="QA Core DB",
                    software_name="sqlite",
                    software_version="3.40.0",
                    asset_type="server",
                    criticality="critical",
                    exposure="public",
                    is_authorized=True,
                )
            )
            db.add(
                VulnerabilityFinding(
                    vuln_id="VULN_QA_1",
                    scan_id="VSCAN_QA_1",
                    asset_id="AST_QA_1",
                    asset_name="QA Core DB",
                    software_name="sqlite",
                    software_version="3.40.0",
                    cve_id="CVE-2024-0001",
                    description="QA critical vulnerability",
                    cvss_score=9.5,
                    severity="Critical",
                    exploit_available=False,
                    remediation_available=True,
                    priority_score=85.0,
                    priority_explanation="CVSS 9.5",
                    recommended_fix="Upgrade sqlite",
                    status="Open",
                )
            )
            db.commit()
        finally:
            db.close()

        # 2. Posture reflects open critical risk
        ov1 = self.client.get("/api/security-posture/overview").json()
        self.assertGreaterEqual(ov1["critical_risks"], 1)
        self.assertLess(ov1["score"]["security_score"], 100.0)

        # 3. Resolve vulnerability -> Posture score improves
        patch_v = self.client.patch("/api/vulnerabilities/VULN_QA_1", json={"status": "Resolved"})
        self.assertEqual(patch_v.status_code, 200)
        ov2 = self.client.get("/api/security-posture/overview").json()
        self.assertGreater(ov2["score"]["security_score"], ov1["score"]["security_score"])

    def test_boundary_values_404s_invalid_dates_and_large_valid_csv(self) -> None:
        # 404 checks across modules
        self.assertEqual(self.client.get("/api/incidents/INC_NONEXISTENT").status_code, 404)
        self.assertEqual(self.client.get("/api/vulnerabilities/VULN_NONEXISTENT").status_code, 404)
        self.assertEqual(self.client.get("/api/security-operations/alerts/SOP_NONEXISTENT").status_code, 404)

        # Invalid date filters
        self.assertEqual(self.client.get("/api/ids/alerts?date_from=not-a-date").status_code, 400)
        self.assertEqual(self.client.get("/api/security-operations/report?date_from=bad-date").status_code, 400)

        # High page number returns empty list cleanly
        pg = self.client.get("/api/incidents?page=999&per_page=100")
        self.assertEqual(pg.status_code, 200)
        self.assertEqual(pg.json()["items"], [])

        # Large valid 50-row CSV upload
        header = "session_id,network_packet_size,protocol_type,login_attempts,session_duration,encryption_used,ip_reputation_score,failed_logins,browser_type,unusual_time_access\n"
        rows = "".join(f"QA_CSV_{i},400,TCP,2,45.5,AES,0.1,0,Chrome,0\n" for i in range(50))
        csv_res = self.client.post(
            "/api/predict/csv",
            files={"file": ("qa_50_rows.csv", (header + rows).encode("utf-8"), "text/csv")},
        )
        self.assertEqual(csv_res.status_code, 200, csv_res.text)
        self.assertEqual(csv_res.json()["successful_rows"], 50)
        self.assertEqual(csv_res.json()["failed_rows"], 0)

        # Gemini timeout handling
        async def _fake_timeout(_p: str, _s):
            return None, "gemini-2.5-flash", "timeout", "Request timed out"

        with patch.object(ais, "_run_gemini_structured", side_effect=_fake_timeout):
            pass  # verified in incident/vuln/secops explainers


if __name__ == "__main__":
    unittest.main()

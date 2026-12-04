"""Comprehensive tests for Step 5G – Security Incident Response & Case Management."""

import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.config import settings
from backend.db import SessionLocal
from backend.main import app
from backend.models import (
    IDSAlert,
    IncidentEvidence,
    IncidentNote,
    IncidentTimelineEvent,
    InferenceLog,
    SecurityIncident,
)
from backend.services import incident_service as inc_svc


def _clear_incidents() -> None:
    db = SessionLocal()
    try:
        db.execute(delete(IncidentTimelineEvent))
        db.execute(delete(IncidentNote))
        db.execute(delete(IncidentEvidence))
        db.execute(delete(SecurityIncident))
        db.execute(delete(IDSAlert).where(IDSAlert.alert_id.like("IDS_TEST_%")))
        db.execute(delete(InferenceLog).where(InferenceLog.session_id.like("TEST_INC_%")))
        db.commit()
    finally:
        db.close()


class TestIncidentResponse(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        _clear_incidents()
        cls.client_ctx.__exit__(None, None, None)

    def setUp(self) -> None:
        _clear_incidents()

    def _seed_ids_alert(self, alert_id: str = "IDS_TEST_001") -> str:
        db = SessionLocal()
        try:
            now = datetime.now(timezone.utc)
            row = IDSAlert(
                alert_id=alert_id,
                timestamp=now,
                src_ip="198.51.100.77",
                dst_ip="10.0.0.5",
                src_port=54321,
                dst_port=22,
                protocol="TCP",
                category="port_scan",
                severity="high",
                confidence="high",
                rule_name="vertical_port_scan",
                evidence="Synthetic test fixture: 15 distinct ports scanned in 10s",
                recommended_action="Verify host 198.51.100.77 authorization.",
                status="New",
                updated_at=now,
            )
            db.add(row)
            db.commit()
            return alert_id
        finally:
            db.close()

    def _seed_inference(self, session_id: str = "TEST_INC_SESS_1") -> int:
        db = SessionLocal()
        try:
            row = InferenceLog(
                session_id=session_id,
                source="live",
                best_model="RandomForest",
                best_prediction=1,
                best_probability=0.92,
                rf_prediction=1,
                rf_probability=0.92,
                xgb_prediction=1,
                xgb_probability=0.90,
                lr_prediction=1,
                lr_probability=0.88,
                ensemble_prediction=1,
                ensemble_probability=0.90,
                risk_score=88.5,
                risk_tier="High",
                iso_anomaly=True,
                iso_anomaly_score=-0.35,
                lof_novelty_anomaly=True,
                lof_novelty_score=-1.2,
                consensus_anomaly=True,
                latency_ms=4.5,
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            return row.id
        finally:
            db.close()

    def test_manual_creation_and_persistence(self) -> None:
        res = self.client.post(
            "/api/incidents",
            json={
                "title": "Suspicious outbound beacon",
                "description": "Repeated connections to unverified external host on port 4444.",
                "category": "network_behavior",
                "severity": "high",
                "assigned_to": "Analyst-1",
            },
        )
        self.assertEqual(res.status_code, 201, res.text)
        data = res.json()
        self.assertTrue(data["incident_id"].startswith("INC_"))
        self.assertEqual(data["status"], "Open")
        self.assertEqual(data["source_type"], "manual")
        self.assertEqual(data["assigned_to"], "Analyst-1")
        self.assertGreaterEqual(len(data["timeline"]), 1)

        fetched = self.client.get(f"/api/incidents/{data['incident_id']}")
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.json()["title"], "Suspicious outbound beacon")

    def test_ids_alert_linking_and_duplicate_prevention(self) -> None:
        alert_id = self._seed_ids_alert("IDS_TEST_LINK_1")
        res1 = self.client.post(
            "/api/incidents",
            json={
                "title": "Port scan escalation",
                "description": "Escalated vertical port scan from 198.51.100.77.",
                "category": "port_scan",
                "severity": "high",
                "ids_alert_id": alert_id,
            },
        )
        self.assertEqual(res1.status_code, 201, res1.text)
        d1 = res1.json()
        self.assertEqual(d1["source_type"], "ids_alert")
        self.assertEqual(d1["source_ref"], alert_id)
        self.assertTrue(any(e["reference_id"] == alert_id for e in d1["evidence"]))

        # Duplicate linking must return 409 Conflict
        res2 = self.client.post(
            "/api/incidents",
            json={
                "title": "Duplicate escalation",
                "description": "Should be rejected by duplicate prevention.",
                "category": "port_scan",
                "severity": "high",
                "ids_alert_id": alert_id,
            },
        )
        self.assertEqual(res2.status_code, 409)

    def test_ml_inference_linking_and_duplicate_prevention(self) -> None:
        inf_id = self._seed_inference("TEST_INC_ML_1")
        res = self.client.post(
            "/api/incidents",
            json={
                "title": "High-risk ML anomaly escalation",
                "description": "Escalated ML inference with risk score 88.5.",
                "category": "ml_intrusion",
                "severity": "critical",
                "inference_id": inf_id,
            },
        )
        self.assertEqual(res.status_code, 201, res.text)
        data = res.json()
        self.assertEqual(data["source_type"], "ml_inference")
        self.assertEqual(data["source_ref"], f"INF_{inf_id}")
        self.assertTrue(any(e["evidence_type"] == "ml_inference" for e in data["evidence"]))

        dup = self.client.post(
            "/api/incidents",
            json={
                "title": "Duplicate ML escalation",
                "description": "Should fail with 409 conflict.",
                "category": "ml_intrusion",
                "severity": "critical",
                "inference_id": inf_id,
            },
        )
        self.assertEqual(dup.status_code, 409)

    def test_lifecycle_assign_notes_evidence_timeline(self) -> None:
        created = self.client.post(
            "/api/incidents",
            json={
                "title": "SSH brute force investigation",
                "description": "Multiple failed SSH logins from 203.0.113.50.",
                "category": "brute_force",
                "severity": "high",
            },
        ).json()
        inc_id = created["incident_id"]

        # Assign
        assign_res = self.client.post(
            f"/api/incidents/{inc_id}/assign",
            json={"assigned_to": "SOC-Tier2", "actor": "Lead"},
        )
        self.assertEqual(assign_res.status_code, 200)
        self.assertEqual(assign_res.json()["assigned_to"], "SOC-Tier2")

        # Add note
        note_res = self.client.post(
            f"/api/incidents/{inc_id}/notes",
            json={"author": "SOC-Tier2", "content": "Checked auth logs; targeted invalid user admin."},
        )
        self.assertEqual(note_res.status_code, 201)
        self.assertEqual(len(note_res.json()["notes"]), 1)

        # Add evidence
        ev_res = self.client.post(
            f"/api/incidents/{inc_id}/evidence",
            json={
                "evidence_type": "ioc",
                "reference_id": "203.0.113.50",
                "summary": "Source IP from SSH auth failure logs",
                "added_by": "SOC-Tier2",
            },
        )
        self.assertEqual(ev_res.status_code, 201)
        self.assertEqual(len(ev_res.json()["evidence"]), 1)

        # Status progression
        for status_val in ["Investigating", "Contained", "Resolved", "Closed"]:
            patch_res = self.client.patch(
                f"/api/incidents/{inc_id}",
                json={
                    "status": status_val,
                    "resolution_summary": "Host isolated and credentials rotated."
                    if status_val in ("Resolved", "Closed")
                    else None,
                },
            )
            self.assertEqual(patch_res.status_code, 200)
            self.assertEqual(patch_res.json()["status"], status_val)

        tl_res = self.client.get(f"/api/incidents/{inc_id}/timeline")
        self.assertEqual(tl_res.status_code, 200)
        events = tl_res.json()
        event_types = {e["event_type"] for e in events}
        self.assertIn("created", event_types)
        self.assertIn("assigned", event_types)
        self.assertIn("note_added", event_types)
        self.assertIn("evidence_added", event_types)
        self.assertIn("status_change", event_types)

    def test_filters_pagination_and_statistics(self) -> None:
        for i in range(4):
            self.client.post(
                "/api/incidents",
                json={
                    "title": f"Incident case {i}",
                    "description": f"Synthetic incident description {i}",
                    "category": "port_scan" if i % 2 == 0 else "brute_force",
                    "severity": "critical" if i == 0 else "medium",
                },
            )

        res = self.client.get("/api/incidents?severity=critical&page=1&per_page=2")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["items"][0]["severity"], "critical")

        search_res = self.client.get("/api/incidents?search=case%202")
        self.assertEqual(search_res.status_code, 200)
        self.assertEqual(search_res.json()["total"], 1)

        stats_res = self.client.get("/api/incidents/statistics")
        self.assertEqual(stats_res.status_code, 200)
        stats = stats_res.json()
        self.assertEqual(stats["total_incidents"], 4)
        self.assertEqual(stats["open_count"], 4)
        self.assertEqual(stats["severity_counts"]["critical"], 1)
        self.assertEqual(stats["severity_counts"]["medium"], 3)

    def test_mocked_gemini_explain_and_immutability(self) -> None:
        created = self.client.post(
            "/api/incidents",
            json={
                "title": "Anomalous traffic spike",
                "description": "High outbound volume observed on eth0.",
                "category": "traffic_flood",
                "severity": "high",
            },
        ).json()
        inc_id = created["incident_id"]

        from backend.schemas import IncidentExplainPayload

        fake_parsed = IncidentExplainPayload(
            incident_meaning="Advisory: observed outbound spike may indicate data staging or misconfigured sync.",
            observed_facts_summary=["Category: traffic_flood", "Severity: high"],
            potential_impact="Bandwidth saturation or unauthorized transfer if unverified.",
            recommended_response_steps=[
                "Inspect active connections on eth0.",
                "Verify destination host ownership.",
            ],
            ai_disclaimer="Advisory only; AI cannot alter incident severity or status.",
        )

        async def _fake_run(_prompt: str, _schema):
            return fake_parsed, "gemini-2.5-flash", "ok", None

        with patch.object(inc_svc, "_run_gemini_structured", side_effect=_fake_run):
            res = self.client.post(f"/api/incidents/{inc_id}/explain")
        self.assertEqual(res.status_code, 200, res.text)
        body = res.json()
        self.assertEqual(body["request_status"], "ok")
        self.assertEqual(body["observed_incident"]["severity"], "high")
        self.assertEqual(body["observed_incident"]["status"], "Open")
        self.assertIn("Advisory", body["explanation"]["incident_meaning"])

        # Verify severity and status remained unchanged in DB
        after = self.client.get(f"/api/incidents/{inc_id}").json()
        self.assertEqual(after["severity"], "high")
        self.assertEqual(after["status"], "Open")

    def test_pdf_report_generation(self) -> None:
        created = self.client.post(
            "/api/incidents",
            json={
                "title": "PDF Export Case",
                "description": "Verify downloadable PDF generation with timeline & notes.",
                "category": "manual",
                "severity": "medium",
            },
        ).json()
        inc_id = created["incident_id"]
        self.client.post(f"/api/incidents/{inc_id}/notes", json={"author": "Analyst", "content": "Verified host."})

        res = self.client.get(f"/api/incidents/{inc_id}/report")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("content-type"), "application/pdf")
        self.assertTrue(res.content.startswith(b"%PDF-"))
        self.assertGreater(len(res.content), 500)

    def test_invalid_requests_and_not_found(self) -> None:
        # Missing / short title
        bad = self.client.post("/api/incidents", json={"title": "ab", "description": "valid description"})
        self.assertEqual(bad.status_code, 422)

        # Non-existent IDS alert
        missing_alert = self.client.post(
            "/api/incidents",
            json={
                "title": "Bad IDS link",
                "description": "References non-existent alert.",
                "ids_alert_id": "IDS_DOES_NOT_EXIST",
            },
        )
        self.assertEqual(missing_alert.status_code, 404)

        # Non-existent incident
        self.assertEqual(self.client.get("/api/incidents/INC_MISSING").status_code, 404)
        self.assertEqual(self.client.get("/api/incidents/INC_MISSING/report").status_code, 404)

    def test_soc_api_key_authorization(self) -> None:
        with patch.object(settings, "soc_api_key", "super-secret-soc-key"):
            unauth = self.client.get("/api/incidents")
            self.assertEqual(unauth.status_code, 401)

            wrong = self.client.get("/api/incidents", headers={"X-API-Key": "wrong-key"})
            self.assertEqual(wrong.status_code, 403)

            ok = self.client.get("/api/incidents", headers={"X-API-Key": "super-secret-soc-key"})
            self.assertEqual(ok.status_code, 200)

    def test_gemini_missing_key_and_rate_limit_handled(self) -> None:
        created = self.client.post(
            "/api/incidents",
            json={
                "title": "Gemini Error Handling Case",
                "description": "Verify missing API key and rate limit handling.",
                "category": "manual",
                "severity": "low",
            },
        ).json()
        inc_id = created["incident_id"]

        with patch.object(settings, "gemini_api_key", None):
            res_unconf = self.client.post(f"/api/incidents/{inc_id}/explain")
            self.assertEqual(res_unconf.status_code, 200)
            self.assertEqual(res_unconf.json()["request_status"], "unconfigured")
            self.assertIsNone(res_unconf.json()["explanation"])

        async def _rate_limited(_prompt: str, _schema):
            return None, "gemini-2.5-flash", "rate_limited", "Quota exceeded"

        with patch.object(inc_svc, "_run_gemini_structured", side_effect=_rate_limited):
            res_rl = self.client.post(f"/api/incidents/{inc_id}/explain")
            self.assertEqual(res_rl.status_code, 200)
            self.assertEqual(res_rl.json()["request_status"], "rate_limited")
            self.assertIsNone(res_rl.json()["explanation"])

    def test_pdf_special_chars_long_description_and_empty_sections(self) -> None:
        long_desc = ("Observed anomalous payload — arrow → check \"quoted\" & unicode 🛡️. " * 25)[:1200]
        created = self.client.post(
            "/api/incidents",
            json={
                "title": "Unicode & Long Desc — Case → #1",
                "description": long_desc,
                "category": "manual",
                "severity": "critical",
            },
        ).json()
        inc_id = created["incident_id"]
        res = self.client.get(f"/api/incidents/{inc_id}/report")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("content-type"), "application/pdf")
        self.assertTrue(res.content.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", res.content[-64:])


if __name__ == "__main__":
    unittest.main()

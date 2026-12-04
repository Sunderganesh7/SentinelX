"""Comprehensive tests for Step 5J – Automated Security Operations & Alert Management."""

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
    NetworkMonitorEvent,
    SecOpsAlert,
    SecOpsAlertHistory,
    SecOpsAlertNote,
    SecOpsCorrelation,
    SecOpsNotification,
    SecOpsWorkflowRule,
    SecurityIncident,
)
from backend.schemas import SecOpsExplainPayload
from backend.services import secops_service as so


def _clear_secops() -> None:
    db = SessionLocal()
    try:
        db.execute(delete(SecOpsAlertHistory))
        db.execute(delete(SecOpsAlertNote))
        db.execute(delete(SecOpsAlert))
        db.execute(delete(SecOpsCorrelation))
        db.execute(delete(SecOpsNotification))
        db.execute(delete(SecOpsWorkflowRule))
        db.execute(delete(IDSAlert).where(IDSAlert.alert_id.like("IDS_SO_%")))
        db.execute(delete(NetworkMonitorEvent).where(NetworkMonitorEvent.event_id.like("NET_SO_%")))
        db.execute(delete(SecurityIncident).where(SecurityIncident.title.like("[Auto-SecOps]%") | SecurityIncident.title.like("Escalated SecOps%")))
        db.commit()
    finally:
        db.close()


class TestSecurityOperations(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        _clear_secops()
        cls.client_ctx.__exit__(None, None, None)

    def setUp(self) -> None:
        _clear_secops()

    def _seed_source_events(self) -> None:
        db = SessionLocal()
        try:
            now = datetime.now(timezone.utc)
            db.add(
                IDSAlert(
                    alert_id="IDS_SO_1",
                    timestamp=now,
                    src_ip="203.0.113.99",
                    dst_ip="10.0.0.15",
                    protocol="TCP",
                    category="port_scan",
                    severity="critical",
                    confidence="high",
                    rule_name="vertical_port_scan",
                    evidence="Synthetic critical scan from 203.0.113.99",
                    recommended_action="Investigate 203.0.113.99.",
                    status="New",
                    updated_at=now,
                )
            )
            db.add(
                NetworkMonitorEvent(
                    event_id="NET_SO_1",
                    interface="eth0",
                    timestamp=now,
                    src_ip="203.0.113.99",
                    dst_ip="10.0.0.15",
                    protocol="TCP",
                    direction="incoming",
                    severity="high",
                    rule_name="excessive_connections",
                    reason="Synthetic connection spike from 203.0.113.99",
                    is_suspicious_indicator=True,
                )
            )
            db.commit()
        finally:
            db.close()

    def test_aggregation_dedup_correlation_and_workflows(self) -> None:
        self._seed_source_events()

        ov1 = self.client.get("/api/security-operations/overview")
        self.assertEqual(ov1.status_code, 200, ov1.text)
        total1 = ov1.json()["total_alerts"]
        self.assertGreaterEqual(total1, 2)

        # Second sync must NOT create duplicate alerts
        ov2 = self.client.get("/api/security-operations/overview")
        self.assertEqual(ov2.json()["total_alerts"], total1)

        # Verify shared IP correlation
        corrs = self.client.get("/api/security-operations/correlations")
        self.assertEqual(corrs.status_code, 200)
        self.assertTrue(any(c["indicator_value"] == "203.0.113.99" for c in corrs.json()))

        # Verify workflow execution & notifications
        wfs = self.client.get("/api/security-operations/workflows").json()
        self.assertGreaterEqual(len(wfs), 3)
        notifs = self.client.get("/api/security-operations/notifications").json()
        self.assertGreaterEqual(len(notifs), 1)
        nid = notifs[0]["notification_id"]
        mark = self.client.patch(f"/api/security-operations/notifications/{nid}", json={"is_read": True})
        self.assertEqual(mark.status_code, 200)
        self.assertTrue(mark.json()["is_read"])

    def test_lifecycle_assign_notes_escalate_link_gemini_pdf_auth(self) -> None:
        self._seed_source_events()
        alerts = self.client.get("/api/security-operations/alerts").json()["items"]
        net_alert = next(a for a in alerts if a["source_ref"] == "NET_SO_1")
        aid = net_alert["alert_id"]

        # Assign
        asgn = self.client.post(f"/api/security-operations/alerts/{aid}/assign", json={"assigned_to": "Analyst-J"})
        self.assertEqual(asgn.status_code, 200)
        self.assertEqual(asgn.json()["assigned_to"], "Analyst-J")

        # Note
        note = self.client.post(f"/api/security-operations/alerts/{aid}/notes", json={"author": "Analyst-J", "content": "Checking flow logs."})
        self.assertEqual(note.status_code, 201)
        self.assertEqual(len(note.json()["notes"]), 1)

        # Escalate
        esc = self.client.post(f"/api/security-operations/alerts/{aid}/escalate", json={"actor": "Analyst-J"})
        self.assertEqual(esc.status_code, 200)
        self.assertEqual(esc.json()["status"], "Escalated")
        self.assertTrue(esc.json()["related_incident_id"].startswith("INC_"))

        # Status change
        upd = self.client.patch(f"/api/security-operations/alerts/{aid}", json={"status": "Resolved", "resolution_notes": "Confirmed benign scan."})
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["status"], "Resolved")
        self.assertGreaterEqual(len(upd.json()["history"]), 4)

        # Gemini AI
        fake_exp = SecOpsExplainPayload(
            alert_summary="Repeated connection spike from 203.0.113.99.",
            suspicious_indicators=["203.0.113.99"],
            correlated_context="Correlated with IDS vertical_port_scan.",
            potential_impact="Port enumeration.",
            investigation_steps=["Review firewall logs."],
            incident_summary_draft="Port scan & connection spike from 203.0.113.99.",
            ai_disclaimer="Advisory only.",
        )

        async def _fake_run(_p: str, _s):
            return fake_exp, "gemini-2.5-flash", "ok", None

        with patch.object(so, "_run_gemini_structured", side_effect=_fake_run):
            exp = self.client.post(f"/api/security-operations/alerts/{aid}/explain")
        self.assertEqual(exp.status_code, 200)
        self.assertEqual(exp.json()["request_status"], "ok")

        with patch.object(settings, "gemini_api_key", None):
            unconf = self.client.post(f"/api/security-operations/alerts/{aid}/explain")
        self.assertEqual(unconf.json()["request_status"], "unconfigured")

        # PDF
        pdf = self.client.get("/api/security-operations/report")
        self.assertEqual(pdf.status_code, 200)
        self.assertEqual(pdf.headers.get("content-type"), "application/pdf")
        self.assertTrue(pdf.content.startswith(b"%PDF-"))

        # Auth
        with patch.object(settings, "soc_api_key", "secops-secret"):
            self.assertEqual(self.client.get("/api/security-operations/overview").status_code, 401)
            self.assertEqual(self.client.get("/api/security-operations/overview", headers={"X-API-Key": "bad"}).status_code, 403)
            self.assertEqual(self.client.get("/api/security-operations/overview", headers={"X-API-Key": "secops-secret"}).status_code, 200)


if __name__ == "__main__":
    unittest.main()

"""Comprehensive tests for Advanced Intrusion Detection System (Step 5F)."""

import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.config import settings
from backend.db import SessionLocal
from backend.main import app
from backend.models import IDSAlert, IDSRuleConfig
from backend.services import ai_analyst_service as ais
from backend.services.ids_service import (
    detect_port_scans,
    detect_traffic_floods_and_behavior,
    ids_service,
    init_ids_rules,
)


def _clear_ids() -> None:
    db = SessionLocal()
    try:
        db.execute(delete(IDSAlert))
        db.execute(delete(IDSRuleConfig))
        init_ids_rules(db)
        db.commit()
    finally:
        db.close()
    ids_service._observations.clear()
    ids_service._cooldowns.clear()


class TestIntrusionDetectionSystem(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()
        _clear_ids()

    @classmethod
    def tearDownClass(cls) -> None:
        _clear_ids()
        cls.client_ctx.__exit__(None, None, None)

    def setUp(self) -> None:
        _clear_ids()

    def test_horizontal_vertical_and_sequential_port_scans(self) -> None:
        now = datetime.now(timezone.utc)
        db = SessionLocal()
        try:
            rules = {r.rule_name: r for r in db.query(IDSRuleConfig).all()}
        finally:
            db.close()

        # Vertical + Sequential (ports 8001..8005 on 1 target) + Horizontal (port 22 across 4 hosts)
        obs = [
            {"timestamp": now, "src_ip": "198.51.100.10", "dst_ip": "192.168.1.50", "dst_port": p, "protocol": "TCP"}
            for p in (8001, 8002, 8003, 8004, 8005)
        ] + [
            {"timestamp": now, "src_ip": "198.51.100.20", "dst_ip": f"192.168.1.{10 + i}", "dst_port": 22, "protocol": "TCP"}
            for i in range(4)
        ]
        alerts = detect_port_scans(obs, rules, now)
        rule_names = {a["rule_name"] for a in alerts}
        self.assertEqual(rule_names, {"vertical_port_scan", "sequential_port_scan", "horizontal_port_scan"})

    def test_traffic_flood_syn_and_network_behavior(self) -> None:
        now = datetime.now(timezone.utc)
        db = SessionLocal()
        try:
            rules = {r.rule_name: r for r in db.query(IDSRuleConfig).all()}
        finally:
            db.close()

        conns = [
            {"protocol": "TCP", "src_ip": "192.168.1.10", "src_port": 50000 + i, "dst_ip": "203.0.113.5", "dst_port": 4444 if i == 0 else 443, "status": "SYN_RECV"}
            for i in range(25)
        ]
        alerts = detect_traffic_floods_and_behavior(
            connections=conns,
            bytes_in_delta=200_000,
            bytes_out_delta=50_000,
            rolling_avg_bytes=10_000.0,
            rules=rules,
            now=now,
        )
        names = {a["rule_name"] for a in alerts}
        self.assertIn("traffic_volume_spike", names)
        self.assertIn("excessive_connections_flood", names)
        self.assertIn("potential_syn_flood", names)
        self.assertIn("unusual_port_activity", names)
        self.assertIn("repeated_connection_failures", names)

        # Also verify 10th rule: unexpected_protocol_ratio (UDP > 60% across >= 10 sockets)
        udp_conns = [{"protocol": "UDP", "src_ip": "192.168.1.10", "dst_ip": "8.8.8.8", "dst_port": 53, "status": "NONE"} for _ in range(8)]
        udp_conns += [{"protocol": "TCP", "src_ip": "192.168.1.10", "dst_ip": "8.8.8.8", "dst_port": 443, "status": "ESTABLISHED"} for _ in range(2)]
        udp_alerts = detect_traffic_floods_and_behavior(
            connections=udp_conns, bytes_in_delta=100, bytes_out_delta=100,
            rolling_avg_bytes=100.0, rules=rules, now=now,
        )
        self.assertIn("unexpected_protocol_ratio", {a["rule_name"] for a in udp_alerts})

    def test_brute_force_logs_dedup_status_update_and_explain(self) -> None:
        # 1. Ingest 5 failed SSH auth logs -> creates 1 brute_force alert
        events = [
            {"source_ip": "203.0.113.77", "username": "admin", "service": "ssh", "success": False}
            for _ in range(5)
        ]
        r1 = self.client.post("/api/ids/auth-logs", json={"events": events})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(len(r1.json()), 1)
        alert_id = r1.json()[0]["alert_id"]
        self.assertEqual(r1.json()[0]["category"], "brute_force")

        # 2. Duplicate suppression within cooldown window -> 0 new alerts
        r2 = self.client.post("/api/ids/auth-logs", json={"events": events})
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(len(r2.json()), 0)

        # 3. Filter & pagination
        r_list = self.client.get("/api/ids/alerts", params={"category": "brute_force", "src_ip": "203.0.113.77"})
        self.assertEqual(r_list.status_code, 200)
        self.assertEqual(r_list.json()["total"], 1)

        # 4. Update status to False Positive with analyst notes
        r_patch = self.client.patch(
            f"/api/ids/alerts/{alert_id}",
            json={"status": "False Positive", "analyst_notes": "Authorized pentest host"},
        )
        self.assertEqual(r_patch.status_code, 200)
        self.assertEqual(r_patch.json()["status"], "False Positive")
        self.assertEqual(r_patch.json()["analyst_notes"], "Authorized pentest host")

        # 5. Gemini Explain Alert (mocked) preserves original severity
        mock_explain = json.dumps({
            "alert_meaning": "5 failed SSH logins from 203.0.113.77.",
            "evidence_explained": ["5 failed SSH attempts targeting admin"],
            "potential_impact": "Potential unauthorized SSH access if credentials are weak.",
            "investigation_steps": ["Check /var/log/auth.log", "Verify source IP ownership"],
            "possible_false_positives": ["Authorized pentest or misconfigured script"],
            "ai_disclaimer": "Advisory only.",
        })
        with patch.object(settings, "gemini_api_key", "mock-gem"), \
             patch.object(ais, "_call_gemini_sync", return_value=mock_explain):
            r_exp = self.client.post(f"/api/ids/alerts/{alert_id}/explain")
            self.assertEqual(r_exp.status_code, 200)
            self.assertEqual(r_exp.json()["request_status"], "ok")
            self.assertEqual(r_exp.json()["observed_alert"]["severity"], "high")

    def test_rules_status_statistics_and_invalid_requests(self) -> None:
        r_st = self.client.get("/api/ids/status")
        self.assertEqual(r_st.status_code, 200)
        self.assertEqual(r_st.json()["rules_total"], 10)

        r_stat = self.client.get("/api/ids/statistics")
        self.assertEqual(r_stat.status_code, 200)

        r_up = self.client.post("/api/ids/rules", json={"rule_name": "vertical_port_scan", "threshold": 8})
        self.assertEqual(r_up.status_code, 200)
        self.assertEqual(r_up.json()["threshold"], 8)

        self.assertEqual(self.client.post("/api/ids/rules", json={"rule_name": "no_such_rule"}).status_code, 404)
        self.assertEqual(self.client.post("/api/ids/rules", json={"rule_name": "vertical_port_scan", "threshold": 0}).status_code, 422)
        self.assertEqual(self.client.patch("/api/ids/alerts/IDS_MISSING", json={"status": "Resolved"}).status_code, 404)

    def test_filters_pagination_and_step5e_integration(self) -> None:
        # Step 5E evaluate_network_sample creates real persisted IDS alerts
        conns = [
            {"protocol": "TCP", "src_ip": "192.168.1.50", "src_port": 50000 + i, "dst_ip": "1.1.1.1", "dst_port": 4444 if i == 0 else 80 + i, "status": "ESTABLISHED"}
            for i in range(6)
        ]
        db = SessionLocal()
        try:
            created = ids_service.evaluate_network_sample(
                db, connections=conns, bytes_in_delta=100, bytes_out_delta=100, rolling_avg_bytes=100.0
            )
            self.assertGreaterEqual(len(created), 2)
        finally:
            db.close()

        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        r_p1 = self.client.get("/api/ids/alerts", params={"page": 1, "per_page": 1, "date_from": today, "date_to": today})
        self.assertEqual(r_p1.status_code, 200)
        self.assertGreaterEqual(r_p1.json()["total"], 2)
        self.assertEqual(len(r_p1.json()["items"]), 1)
        self.assertGreaterEqual(r_p1.json()["total_pages"], 2)


if __name__ == "__main__":
    unittest.main()

"""Step 6C – Real-Time SOC Monitoring, End-to-End Pipeline, Failure & Latency Verification."""

import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from sqlalchemy import delete
from sqlalchemy.exc import OperationalError

from backend.config import settings
from backend.db import SessionLocal, get_db
from backend.main import app
from backend.models import (
    IDSAlert,
    InferenceLog,
    NetworkMonitorEvent,
    SecOpsAlert,
    SecOpsAlertHistory,
    SecOpsAlertNote,
    SecOpsCorrelation,
    SecOpsNotification,
    SecurityIncident,
    SubmittedSession,
)
from backend.services.ids_service import detect_port_scans, ids_service
from backend.services.ml_service import ml_service
from backend.services.network_monitor_service import network_monitor_service


def _clear_6c() -> None:
    db = SessionLocal()
    try:
        db.execute(delete(SecOpsAlertHistory))
        db.execute(delete(SecOpsAlertNote))
        db.execute(delete(SecOpsAlert))
        db.execute(delete(SecOpsCorrelation))
        db.execute(delete(SecOpsNotification))
        db.execute(delete(IDSAlert).where(IDSAlert.alert_id.like("IDS_6C_%") | (IDSAlert.src_ip == "198.51.100.250")))
        db.execute(delete(NetworkMonitorEvent).where(NetworkMonitorEvent.event_id.like("NET_6C_%")))
        db.execute(delete(SecurityIncident).where(SecurityIncident.title.like("[Auto-SecOps]%") | SecurityIncident.title.like("6C %")))
        db.execute(delete(SubmittedSession).where(SubmittedSession.session_id.like("TEST_6C_%")))
        db.execute(delete(InferenceLog).where(InferenceLog.session_id.like("TEST_6C_%")))
        db.commit()
    finally:
        db.close()
    ids_service._observations.clear()
    ids_service._cooldowns.clear()


class TestRealtimeSOCVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        network_monitor_service.stop()
        _clear_6c()
        cls.client_ctx.__exit__(None, None, None)

    def setUp(self) -> None:
        network_monitor_service.stop()
        _clear_6c()

    def test_phase2_network_monitor_discovery_restart_and_errors(self) -> None:
        ifaces = self.client.get("/api/network/interfaces")
        self.assertEqual(ifaces.status_code, 200)
        iface_list = ifaces.json()
        self.assertGreaterEqual(len(iface_list), 1)
        first_iface = iface_list[0]["name"]

        # Unavailable interface
        bad = self.client.post("/api/network/start", json={"interface": "NONEXISTENT_IFACE_999"})
        self.assertEqual(bad.status_code, 400)

        # Start -> Stop -> Restart recovery on real interface
        t0 = time.perf_counter()
        st1 = self.client.post("/api/network/start", json={"interface": first_iface})
        start_ms = round((time.perf_counter() - t0) * 1000, 2)
        self.assertEqual(st1.status_code, 200)
        self.assertTrue(st1.json()["is_running"])

        time.sleep(0.4)
        stats = self.client.get("/api/network/statistics")
        self.assertEqual(stats.status_code, 200)
        self.assertTrue(stats.json()["is_running"])

        stop1 = self.client.post("/api/network/stop")
        self.assertEqual(stop1.status_code, 200)
        self.assertFalse(stop1.json()["is_running"])

        # Restart recovery
        st2 = self.client.post("/api/network/start", json={"interface": first_iface})
        self.assertEqual(st2.status_code, 200)
        self.assertTrue(st2.json()["is_running"])
        self.client.post("/api/network/stop")
        print(f"METRIC_NET_START_MS={start_ms}")

    def test_phase4_ml_singleton_and_latency(self) -> None:
        self.assertTrue(ml_service._loaded)
        t0 = time.perf_counter()
        res = self.client.post(
            "/api/predict",
            json={
                "session_id": "TEST_6C_ML_1",
                "network_packet_size": 780,
                "protocol_type": "TCP",
                "login_attempts": 12,
                "session_duration": 180.0,
                "encryption_used": "None",
                "ip_reputation_score": 0.88,
                "failed_logins": 7,
                "browser_type": "Unknown",
                "unusual_time_access": 1,
            },
        )
        ml_ms = round((time.perf_counter() - t0) * 1000, 2)
        self.assertEqual(res.status_code, 200, res.text)
        self.assertIn("risk", res.json())
        print(f"METRIC_ML_PREDICT_MS={ml_ms}")

    def test_phase6_and_8_end_to_end_pipeline_and_concurrency(self) -> None:
        # Stage 1: Network observation -> Stage 2: IDS Detection -> Stage 3: SecOps Alert -> Correlation -> Incident -> Notification
        now = datetime.now(timezone.utc)
        db = SessionLocal()
        try:
            db.add(
                NetworkMonitorEvent(
                    event_id="NET_6C_1",
                    interface="eth0",
                    timestamp=now,
                    src_ip="198.51.100.250",
                    dst_ip="10.0.0.50",
                    protocol="TCP",
                    direction="incoming",
                    severity="high",
                    rule_name="excessive_connections",
                    reason="6C synthetic network spike from 198.51.100.250",
                    is_suspicious_indicator=True,
                )
            )
            db.commit()
        finally:
            db.close()

        # Feed IDS synthetic vertical port scan from same IP
        t_ids0 = time.perf_counter()
        db = SessionLocal()
        try:
            obs = [
                {"src_ip": "198.51.100.250", "dst_ip": "10.0.0.50", "dst_port": p, "protocol": "TCP"}
                for p in range(20, 35)
            ]
            created_ids = ids_service.evaluate_network_sample(
                db,
                connections=obs,
                bytes_in_delta=5000,
                bytes_out_delta=1000,
                rolling_avg_bytes=1000.0,
                now=now,
            )
        finally:
            db.close()
        ids_ms = round((time.perf_counter() - t_ids0) * 1000, 2)
        self.assertGreaterEqual(len(created_ids), 1)
        print(f"METRIC_IDS_EVAL_MS={ids_ms}")

        # Stage 4: Concurrent SecOps sync (6 parallel requests)
        t_sync0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = [
                pool.submit(self.client.get, "/api/security-operations/overview"),
                pool.submit(self.client.get, "/api/security-operations/alerts"),
                pool.submit(self.client.get, "/api/security-operations/correlations"),
                pool.submit(self.client.get, "/api/security-operations/overview"),
                pool.submit(self.client.get, "/api/security-operations/alerts"),
                pool.submit(self.client.get, "/api/security-operations/notifications"),
            ]
            responses = [f.result() for f in futs]
        sync_ms = round((time.perf_counter() - t_sync0) * 1000, 2)
        self.assertTrue(all(r.status_code == 200 for r in responses))
        print(f"METRIC_SECOPS_CONCURRENT_6_MS={sync_ms}")

        # Verify zero duplicate SecOps alerts for NET_6C_1
        alerts = self.client.get("/api/security-operations/alerts?per_page=100").json()["items"]
        net_matches = [a for a in alerts if a["source_ref"] == "NET_6C_1"]
        self.assertEqual(len(net_matches), 1)

        # Verify correlation by shared IP 198.51.100.250
        corrs = self.client.get("/api/security-operations/correlations").json()
        self.assertTrue(any(c["indicator_value"] == "198.51.100.250" for c in corrs))

        # Verify notification created & polling latency
        t_not0 = time.perf_counter()
        notifs = self.client.get("/api/security-operations/notifications").json()
        notif_ms = round((time.perf_counter() - t_not0) * 1000, 2)
        self.assertTrue(
            any("10.0.0.50" in n["message"] or n["alert_id"] == net_matches[0]["alert_id"] for n in notifs)
        )
        print(f"METRIC_NOTIF_POLL_MS={notif_ms}")

    def test_phase9_db_unavailable_and_external_failures_handled_safely(self) -> None:
        # Simulate temporary DB failure
        def _broken_db():
            raise OperationalError("SELECT 1", {}, Exception("simulated db down"))

        app.dependency_overrides[get_db] = _broken_db
        try:
            with TestClient(app, raise_server_exceptions=False) as err_client:
                res = err_client.get("/api/incidents")
                self.assertEqual(res.status_code, 500)
                self.assertEqual(res.json(), {"detail": "Internal server error"})
        finally:
            app.dependency_overrides.clear()

        # Verify recovery after DB restored
        ok = self.client.get("/api/health")
        self.assertEqual(ok.status_code, 200)


if __name__ == "__main__":
    unittest.main()

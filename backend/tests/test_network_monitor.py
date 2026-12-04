"""Comprehensive tests for Real-Time Network Monitoring (Step 5E)."""

import socket
import time
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select

from backend.db import SessionLocal
from backend.main import app
from backend.models import NetworkMonitorEvent, NetworkTrafficSnapshot
from backend.services.network_monitor_service import (
    classify_direction,
    evaluate_detection_rules,
    network_monitor_service,
    parse_protocol,
)


def _cleanup_net_db() -> None:
    db = SessionLocal()
    try:
        db.execute(delete(NetworkMonitorEvent))
        db.execute(delete(NetworkTrafficSnapshot))
        db.commit()
    finally:
        db.close()


class TestNetworkMonitoring(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()
        _cleanup_net_db()

    @classmethod
    def tearDownClass(cls) -> None:
        network_monitor_service.stop()
        _cleanup_net_db()
        cls.client_ctx.__exit__(None, None, None)

    def test_protocol_and_direction_parsing(self) -> None:
        self.assertEqual(parse_protocol(socket.SOCK_STREAM), "TCP")
        self.assertEqual(parse_protocol(socket.SOCK_DGRAM), "UDP")
        self.assertEqual(parse_protocol(socket.SOCK_RAW), "ICMP")
        self.assertEqual(parse_protocol("icmp"), "ICMP")

        local_ips = {"192.168.1.202"}
        self.assertEqual(classify_direction("127.0.0.1", "127.0.0.1", 5000, 3000, local_ips), "local")
        self.assertEqual(classify_direction("192.168.1.202", "8.8.8.8", 55000, 443, local_ips), "outgoing")
        self.assertEqual(classify_direction("203.0.113.5", "192.168.1.202", 55000, 443, local_ips), "incoming")
        self.assertEqual(classify_direction("192.168.1.202", None, 8000, None, local_ips, "LISTEN"), "incoming")

    def test_detection_rules_all_six_triggers(self) -> None:
        now = datetime.now(timezone.utc)
        conns = []
        # 15 connections to same remote IP across 6 distinct ports + unusual port 4444 + SYN_SENT + >60% UDP
        for i in range(15):
            conns.append({
                "protocol": "UDP" if i < 11 else "TCP",
                "direction": "outgoing",
                "src_ip": "192.168.1.202",
                "src_port": 50000 + i,
                "dst_ip": "203.0.113.99",
                "dst_port": 4444 if i == 0 else 8000 + (i % 6),
                "status": "SYN_SENT",
            })

        alerts = evaluate_detection_rules(
            interface="Wi-Fi",
            timestamp=now,
            bytes_in_delta=200_000,
            bytes_out_delta=50_000,
            rolling_avg_bytes=10_000.0,
            avg_packet_size=1200,
            connections=conns,
        )
        rules_triggered = {a["rule_name"] for a in alerts}
        self.assertEqual(
            rules_triggered,
            {
                "traffic_spike",
                "unusual_port",
                "excessive_connections",
                "repeated_failed_connections",
                "possible_port_scan",
                "unusual_protocol_distribution",
            },
        )
        self.assertTrue(all(a["is_suspicious_indicator"] for a in alerts))

    def test_interfaces_invalid_and_permission_errors(self) -> None:
        r_if = self.client.get("/api/network/interfaces")
        self.assertEqual(r_if.status_code, 200)
        ifaces = r_if.json()
        self.assertGreaterEqual(len(ifaces), 1)

        # Invalid interface -> 400
        r_bad = self.client.post("/api/network/start", json={"interface": "nonexistent_iface_99"})
        self.assertEqual(r_bad.status_code, 400)

        # Permission error -> 403
        target_if = ifaces[0]["name"]
        with patch("backend.services.network_monitor_service.psutil.net_connections", side_effect=PermissionError("denied")):
            r_perm = self.client.post("/api/network/start", json={"interface": target_if})
            self.assertEqual(r_perm.status_code, 403)
            self.assertTrue(self.client.get("/api/network/status").json()["permission_error"])

    def test_real_capture_start_stop_db_and_websocket(self) -> None:
        ifaces = self.client.get("/api/network/interfaces").json()
        preferred = next((i["name"] for i in ifaces if i["is_up"]), ifaces[0]["name"])

        r_start = self.client.post("/api/network/start", json={"interface": preferred})
        self.assertEqual(r_start.status_code, 200)
        self.assertTrue(r_start.json()["is_running"])

        time.sleep(1.4)

        r_stats = self.client.get("/api/network/statistics")
        self.assertEqual(r_stats.status_code, 200)
        stats = r_stats.json()
        self.assertTrue(stats["is_running"])
        self.assertGreaterEqual(len(stats["traffic_series"]), 1)

        with self.client.websocket_connect("/ws/network-monitor") as ws:
            frame = ws.receive_json()
            self.assertIn("status", frame)
            self.assertIn("statistics", frame)
            self.assertIn("events", frame)
            self.assertTrue(frame["status"]["is_running"])

        r_stop = self.client.post("/api/network/stop")
        self.assertEqual(r_stop.status_code, 200)
        self.assertFalse(r_stop.json()["is_running"])

        db = SessionLocal()
        try:
            snap_count = db.scalar(select(func.count()).select_from(NetworkTrafficSnapshot))
            self.assertGreaterEqual(snap_count, 1)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()

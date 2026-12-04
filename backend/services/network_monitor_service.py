"""
Passive Real-Time Network Monitoring Service using psutil.
Captures authorized local interface traffic counters and socket metadata
without injecting packets, modifying traffic, or storing raw payloads.
"""

import socket
import threading
import time
import uuid
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone

import psutil
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.db import SessionLocal
from backend.models import NetworkMonitorEvent, NetworkTrafficSnapshot

SUSPICIOUS_PORTS = {
    23: "Telnet (unencrypted remote shell)",
    445: "SMB (lateral movement / ransomware vector)",
    3389: "RDP (remote desktop brute-force target)",
    4444: "Common reverse-shell / Metasploit port",
    5555: "Common ADB / backdoor port",
    6667: "IRC (botnet C2 vector)",
    31337: "Legacy backdoor / Elite port",
}

ML_COMPATIBILITY_NOTE = (
    "Rule-based passive indicators only — ML classification requires full session "
    "telemetry (login_attempts, failed_logins, encryption_used, ip_reputation_score)."
)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def parse_protocol(sock_type: int | str) -> str:
    """Map socket type or protocol label to TCP, UDP, ICMP, or OTHER."""
    if isinstance(sock_type, str):
        up = sock_type.strip().upper()
        if up in ("TCP", "UDP", "ICMP"):
            return up
        return "OTHER"
    if sock_type == socket.SOCK_STREAM:
        return "TCP"
    if sock_type == socket.SOCK_DGRAM:
        return "UDP"
    if sock_type == socket.SOCK_RAW:
        return "ICMP"
    return "OTHER"


def _is_loopback(ip: str | None) -> bool:
    if not ip:
        return False
    return ip.startswith("127.") or ip == "::1" or ip == "localhost"


def classify_direction(
    src_ip: str | None,
    dst_ip: str | None,
    src_port: int | None,
    dst_port: int | None,
    local_ips: set[str],
    status: str = "",
) -> str:
    """Classify connection direction from socket endpoints and local interface IPs."""
    if not dst_ip:
        return "incoming" if status == "LISTEN" else "unknown"
    if _is_loopback(src_ip) and _is_loopback(dst_ip):
        return "local"
    if dst_ip in local_ips and (src_ip not in local_ips):
        return "incoming"
    if src_port is not None and dst_port is not None:
        if src_port < 1024 and dst_port >= 49152:
            return "incoming"
    return "outgoing"


def evaluate_detection_rules(
    *,
    interface: str,
    timestamp: datetime,
    bytes_in_delta: int,
    bytes_out_delta: int,
    rolling_avg_bytes: float,
    avg_packet_size: int | None,
    connections: list[dict],
) -> list[dict]:
    """
    Evaluate 6 transparent, rule-based suspicious network indicators.
    Returns advisory indicator dicts (never confirmed ML attacks).
    """
    alerts: list[dict] = []

    def _add(rule_name: str, severity: str, reason: str, proto: str = "OTHER",
             src_ip: str | None = None, dst_ip: str | None = None,
             src_port: int | None = None, dst_port: int | None = None,
             direction: str = "unknown") -> None:
        alerts.append({
            "event_id": f"NET_{uuid.uuid4().hex[:10].upper()}",
            "interface": interface,
            "timestamp": timestamp,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "direction": direction,
            "packet_size": avg_packet_size,
            "severity": severity,
            "rule_name": rule_name,
            "reason": f"[Suspicious Indicator] {reason}",
            "is_suspicious_indicator": True,
        })

    # 1. Traffic spike (>3x rolling avg and >50 KB/s)
    total_bytes = bytes_in_delta + bytes_out_delta
    if rolling_avg_bytes > 0 and total_bytes > max(rolling_avg_bytes * 3.0, 50_000):
        _add(
            "traffic_spike",
            "medium",
            f"Traffic spike detected: {total_bytes:,} B/s vs rolling avg {rolling_avg_bytes:,.0f} B/s",
        )

    # 2. Excessive connections (per remote IP >= 15 or total >= 120)
    remote_counts: Counter[str] = Counter()
    failed_like = 0
    ports_per_remote: dict[str, set[int]] = defaultdict(set)
    proto_counts: Counter[str] = Counter()

    for c in connections:
        proto = c.get("protocol", "OTHER")
        proto_counts[proto] += 1
        dst_ip = c.get("dst_ip")
        dst_port = c.get("dst_port")
        src_ip = c.get("src_ip")
        src_port = c.get("src_port")
        status = c.get("status", "")

        if status in ("SYN_SENT", "SYN_RECV", "TIME_WAIT", "CLOSE_WAIT"):
            failed_like += 1

        if dst_ip and not _is_loopback(dst_ip):
            remote_counts[dst_ip] += 1
            if dst_port is not None:
                ports_per_remote[dst_ip].add(dst_port)

        # 4. Unusual / risky ports
        for port_val in (dst_port, src_port):
            if port_val in SUSPICIOUS_PORTS:
                _add(
                    "unusual_port",
                    "high" if port_val in (4444, 5555, 31337, 23) else "medium",
                    f"Connection involving unusual/high-risk port {port_val} ({SUSPICIOUS_PORTS[port_val]})",
                    proto=proto,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    direction=c.get("direction", "unknown"),
                )
                break

    if len(connections) >= 120:
        _add(
            "excessive_connections",
            "medium",
            f"High total active socket count ({len(connections)} sockets)",
        )
    for rip, cnt in remote_counts.items():
        if cnt >= 15:
            _add(
                "excessive_connections",
                "medium",
                f"Excessive connections ({cnt}) to remote IP {rip}",
                proto="TCP",
                dst_ip=rip,
                direction="outgoing",
            )

    # 3. Repeated failed / half-open connections
    if failed_like >= 15:
        _add(
            "repeated_failed_connections",
            "medium",
            f"Elevated half-open / closing sockets ({failed_like} in SYN_SENT/TIME_WAIT/CLOSE_WAIT)",
            proto="TCP",
        )

    # 5. Possible port scan (single remote IP across >= 5 distinct ports)
    for rip, pset in ports_per_remote.items():
        if len(pset) >= 5:
            _add(
                "possible_port_scan",
                "high",
                f"Possible port scan pattern: {len(pset)} distinct ports contacted on {rip}",
                proto="TCP",
                dst_ip=rip,
                direction="outgoing",
            )

    # 6. Unusual protocol distribution (UDP > 60% when >= 10 active sockets)
    total_proto = sum(proto_counts.values())
    if total_proto >= 10 and (proto_counts.get("UDP", 0) / total_proto) > 0.60:
        pct = round(proto_counts["UDP"] / total_proto * 100, 1)
        _add(
            "unusual_protocol_distribution",
            "low",
            f"Unusual protocol distribution: UDP accounts for {pct}% of active sockets",
            proto="UDP",
        )

    return alerts


class NetworkMonitorService:
    """Thread-safe passive background network monitor using psutil."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self.is_running: bool = False
        self.interface: str | None = None
        self.started_at: datetime | None = None
        self.last_error: str | None = None
        self.permission_error: bool = False

        self._local_ips: set[str] = set()
        self._prev_io: tuple[int, int, int, int] | None = None
        self._cooldowns: dict[tuple, float] = {}

        self.total_packets_in: int = 0
        self.total_packets_out: int = 0
        self.total_bytes_in: int = 0
        self.total_bytes_out: int = 0
        self.bandwidth_in_bps: float = 0.0
        self.bandwidth_out_bps: float = 0.0

        self.protocol_counts: dict[str, int] = {"TCP": 0, "UDP": 0, "ICMP": 0}
        self.direction_counts: dict[str, int] = {"incoming": 0, "outgoing": 0, "local": 0}
        self.traffic_series: deque[dict] = deque(maxlen=60)
        self.packet_size_series: deque[dict] = deque(maxlen=60)
        self.active_connections: list[dict] = []
        self.recent_events: deque[dict] = deque(maxlen=200)

    def list_interfaces(self) -> list[dict]:
        """Discover authorized local network interfaces."""
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        out = []
        for name, addr_list in addrs.items():
            st = stats.get(name)
            ipv4 = [a.address for a in addr_list if a.family == socket.AF_INET]
            ipv6 = [a.address for a in addr_list if a.family == socket.AF_INET6]
            out.append({
                "name": name,
                "is_up": bool(st.isup) if st else False,
                "speed_mbps": int(st.speed) if st else 0,
                "ipv4_addresses": ipv4,
                "ipv6_addresses": ipv6,
            })
        return out

    def start(self, interface: str) -> dict:
        """Validate interface, test permissions, and start background passive monitoring."""
        clean_if = interface.strip()
        ifaces = {i["name"]: i for i in self.list_interfaces()}
        if clean_if not in ifaces:
            raise ValueError(f"Unknown network interface: '{clean_if}'")

        # Probe permissions synchronously before spawning thread
        try:
            io_map = psutil.net_io_counters(pernic=True)
            if clean_if not in io_map:
                raise ValueError(f"No I/O counters available for interface '{clean_if}'")
            psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError) as exc:
            with self._lock:
                self.permission_error = True
                self.last_error = "OS permission denied while reading network socket metadata"
            raise PermissionError(self.last_error) from exc

        with self._lock:
            if self.is_running:
                self.stop()

            iface_info = ifaces[clean_if]
            self._local_ips = set(iface_info["ipv4_addresses"] + iface_info["ipv6_addresses"])
            self.interface = clean_if
            self.started_at = _now_utc()
            self.last_error = None
            self.permission_error = False
            self._cooldowns.clear()

            self.total_packets_in = 0
            self.total_packets_out = 0
            self.total_bytes_in = 0
            self.total_bytes_out = 0
            self.bandwidth_in_bps = 0.0
            self.bandwidth_out_bps = 0.0
            self.protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0}
            self.direction_counts = {"incoming": 0, "outgoing": 0, "local": 0}
            self.traffic_series.clear()
            self.packet_size_series.clear()
            self.active_connections = []

            io = io_map[clean_if]
            self._prev_io = (io.packets_recv, io.packets_sent, io.bytes_recv, io.bytes_sent)

            self._stop_event.clear()
            self.is_running = True
            self._thread = threading.Thread(target=self._monitor_loop, name="net-monitor", daemon=True)
            self._thread.start()

        return self.get_status()

    def stop(self) -> dict:
        """Stop background monitoring thread cleanly."""
        thread_to_join = None
        with self._lock:
            self._stop_event.set()
            self.is_running = False
            thread_to_join = self._thread
            self._thread = None

        if thread_to_join is not None and thread_to_join.is_alive():
            thread_to_join.join(timeout=3.0)

        return self.get_status()

    def _sample_once(self) -> None:
        """Collect one passive telemetry sample and evaluate detection rules."""
        now = _now_utc()
        iface = self.interface
        if not iface:
            return

        io_map = psutil.net_io_counters(pernic=True)
        io = io_map.get(iface)
        if io is None:
            raise RuntimeError(f"Interface '{iface}' disappeared")

        prev_pr, prev_ps, prev_br, prev_bs = self._prev_io or (
            io.packets_recv, io.packets_sent, io.bytes_recv, io.bytes_sent
        )
        p_in = max(0, io.packets_recv - prev_pr)
        p_out = max(0, io.packets_sent - prev_ps)
        b_in = max(0, io.bytes_recv - prev_br)
        b_out = max(0, io.bytes_sent - prev_bs)
        self._prev_io = (io.packets_recv, io.packets_sent, io.bytes_recv, io.bytes_sent)

        raw_conns = psutil.net_connections(kind="inet")
        parsed_conns: list[dict] = []
        p_counts = {"TCP": 0, "UDP": 0, "ICMP": 0}
        d_counts = {"incoming": 0, "outgoing": 0, "local": 0}

        for c in raw_conns:
            src_ip = c.laddr.ip if c.laddr else None
            src_port = c.laddr.port if c.laddr else None
            dst_ip = c.raddr.ip if c.raddr else None
            dst_port = c.raddr.port if c.raddr else None

            # Filter to connections matching this interface's IPs when non-loopback IPs exist
            if self._local_ips and src_ip and src_ip not in ("0.0.0.0", "::") and src_ip not in self._local_ips:
                continue

            proto = parse_protocol(c.type)
            if proto in p_counts:
                p_counts[proto] += 1
            direction = classify_direction(src_ip, dst_ip, src_port, dst_port, self._local_ips, c.status)
            if direction in d_counts:
                d_counts[direction] += 1

            parsed_conns.append({
                "protocol": proto,
                "direction": direction,
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "status": c.status,
                "pid": c.pid,
            })

        total_p = p_in + p_out
        avg_pkt = int((b_in + b_out) / total_p) if total_p > 0 else 0

        with self._lock:
            rolling_avg = (
                sum(pt["bytes_in"] + pt["bytes_out"] for pt in self.traffic_series) / len(self.traffic_series)
                if self.traffic_series
                else 0.0
            )

            self.total_packets_in += p_in
            self.total_packets_out += p_out
            self.total_bytes_in += b_in
            self.total_bytes_out += b_out
            self.bandwidth_in_bps = float(b_in)
            self.bandwidth_out_bps = float(b_out)
            self.protocol_counts = p_counts
            self.direction_counts = d_counts
            self.active_connections = parsed_conns[:100]

            ts_label = now.strftime("%H:%M:%S")
            self.traffic_series.append({
                "time": ts_label,
                "bytes_in": b_in,
                "bytes_out": b_out,
                "packets_in": p_in,
                "packets_out": p_out,
            })
            self.packet_size_series.append({
                "time": ts_label,
                "avg_packet_size": avg_pkt,
            })

        raw_alerts = evaluate_detection_rules(
            interface=iface,
            timestamp=now,
            bytes_in_delta=b_in,
            bytes_out_delta=b_out,
            rolling_avg_bytes=rolling_avg,
            avg_packet_size=avg_pkt,
            connections=parsed_conns,
        )

        now_ts = time.time()
        new_events: list[dict] = []
        with self._lock:
            for ev in raw_alerts:
                key = (ev["rule_name"], ev.get("dst_ip"), ev.get("dst_port"))
                if now_ts - self._cooldowns.get(key, 0.0) < 15.0:
                    continue
                self._cooldowns[key] = now_ts
                self.recent_events.appendleft(ev)
                new_events.append(ev)

        self._persist_sample(iface, now, p_in, p_out, b_in, b_out, len(parsed_conns), p_counts, new_events, parsed_conns, rolling_avg)

    def _persist_sample(
        self,
        iface: str,
        now: datetime,
        p_in: int,
        p_out: int,
        b_in: int,
        b_out: int,
        active_conns: int,
        p_counts: dict[str, int],
        new_events: list[dict],
        parsed_conns: list[dict],
        rolling_avg: float,
    ) -> None:
        from backend.services.ids_service import ids_service

        db = SessionLocal()
        try:
            db.add(
                NetworkTrafficSnapshot(
                    interface=iface,
                    timestamp=now,
                    packets_in_delta=p_in,
                    packets_out_delta=p_out,
                    bytes_in_delta=b_in,
                    bytes_out_delta=b_out,
                    active_connections=active_conns,
                    tcp_count=p_counts.get("TCP", 0),
                    udp_count=p_counts.get("UDP", 0),
                    icmp_count=p_counts.get("ICMP", 0),
                )
            )
            for ev in new_events:
                db.add(NetworkMonitorEvent(**ev))
            db.commit()
            ids_service.evaluate_network_sample(
                db,
                connections=parsed_conns,
                bytes_in_delta=b_in,
                bytes_out_delta=b_out,
                rolling_avg_bytes=rolling_avg,
                now=now,
            )
        except Exception:
            db.rollback()
        finally:
            db.close()

    def _monitor_loop(self) -> None:
        while not self._stop_event.wait(1.0):
            try:
                self._sample_once()
            except (psutil.AccessDenied, PermissionError):
                with self._lock:
                    self.permission_error = True
                    self.last_error = "Permission denied during network capture"
                    self.is_running = False
                break
            except Exception as exc:
                with self._lock:
                    self.last_error = f"Monitoring error: {type(exc).__name__}"
                    self.is_running = False
                break

    def get_status(self) -> dict:
        with self._lock:
            return {
                "is_running": self.is_running,
                "interface": self.interface,
                "capture_library": "psutil",
                "started_at": self.started_at,
                "last_error": self.last_error,
                "permission_error": self.permission_error,
                "ml_compatibility_note": ML_COMPATIBILITY_NOTE,
            }

    def get_statistics(self) -> dict:
        with self._lock:
            return {
                "is_running": self.is_running,
                "interface": self.interface,
                "total_packets_in": self.total_packets_in,
                "total_packets_out": self.total_packets_out,
                "total_bytes_in": self.total_bytes_in,
                "total_bytes_out": self.total_bytes_out,
                "bandwidth_in_bps": self.bandwidth_in_bps,
                "bandwidth_out_bps": self.bandwidth_out_bps,
                "active_connections_count": len(self.active_connections),
                "protocol_counts": dict(self.protocol_counts),
                "direction_counts": dict(self.direction_counts),
                "traffic_series": list(self.traffic_series),
                "packet_size_series": list(self.packet_size_series),
                "active_connections": list(self.active_connections),
            }

    def get_recent_events(self, db: Session, limit: int = 50) -> list[dict]:
        with self._lock:
            if self.recent_events:
                return list(self.recent_events)[:limit]
        rows = db.scalars(
            select(NetworkMonitorEvent)
            .order_by(NetworkMonitorEvent.timestamp.desc())
            .limit(limit)
        ).all()
        return [
            {
                "event_id": r.event_id,
                "interface": r.interface,
                "timestamp": r.timestamp,
                "src_ip": r.src_ip,
                "dst_ip": r.dst_ip,
                "src_port": r.src_port,
                "dst_port": r.dst_port,
                "protocol": r.protocol,
                "direction": r.direction,
                "packet_size": r.packet_size,
                "severity": r.severity,
                "rule_name": r.rule_name,
                "reason": r.reason,
                "is_suspicious_indicator": r.is_suspicious_indicator,
            }
            for r in rows
        ]


network_monitor_service = NetworkMonitorService()

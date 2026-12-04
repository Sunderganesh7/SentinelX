"""
Advanced Intrusion Detection System (IDS) Service.
Reuses Step 5E passive network telemetry and authorized authentication logs
to detect port scans, brute-force attempts, traffic floods, and anomalous behavior.
Never fabricates detections or claims brute-force/SYN-flood without required evidence.
"""

import json
import threading
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models import IDSAlert, IDSRuleConfig
from backend.schemas import IDSAlertExplainPayload, IDSAlertExplainResponse, IDSAlertItem
from backend.services.ai_analyst_service import _run_gemini_structured
from backend.services.network_monitor_service import SUSPICIOUS_PORTS

DEFAULT_IDS_RULES = [
    {
        "rule_name": "vertical_port_scan",
        "category": "port_scan",
        "enabled": True,
        "threshold": 5,
        "window_seconds": 60,
        "severity": "high",
        "description": "Single IP contacting >= threshold distinct ports on a single target within window.",
    },
    {
        "rule_name": "horizontal_port_scan",
        "category": "port_scan",
        "enabled": True,
        "threshold": 4,
        "window_seconds": 60,
        "severity": "high",
        "description": "Single IP contacting the same destination port across >= threshold distinct hosts within window.",
    },
    {
        "rule_name": "sequential_port_scan",
        "category": "port_scan",
        "enabled": True,
        "threshold": 4,
        "window_seconds": 60,
        "severity": "medium",
        "description": "Single IP probing >= threshold consecutive/sequential port numbers.",
    },
    {
        "rule_name": "brute_force_auth_failures",
        "category": "brute_force",
        "enabled": True,
        "threshold": 5,
        "window_seconds": 300,
        "severity": "high",
        "description": "Repeated authentication failures from same source IP in authorized SSH/Windows/app logs.",
    },
    {
        "rule_name": "traffic_volume_spike",
        "category": "traffic_flood",
        "enabled": True,
        "threshold": 50000,
        "window_seconds": 60,
        "severity": "medium",
        "description": "Suspected traffic spike (>= 3x rolling avg and >= threshold bytes/s).",
    },
    {
        "rule_name": "excessive_connections_flood",
        "category": "traffic_flood",
        "enabled": True,
        "threshold": 15,
        "window_seconds": 60,
        "severity": "medium",
        "description": "Suspected connection flood (>= threshold active sockets to one remote IP).",
    },
    {
        "rule_name": "potential_syn_flood",
        "category": "traffic_flood",
        "enabled": True,
        "threshold": 25,
        "window_seconds": 60,
        "severity": "critical",
        "description": "Potential SYN flood indicator when SYN_RECV half-open sockets >= threshold (requires packet capture to confirm).",
    },
    {
        "rule_name": "unusual_port_activity",
        "category": "network_behavior",
        "enabled": True,
        "threshold": 1,
        "window_seconds": 60,
        "severity": "high",
        "description": "Active socket involving high-risk/uncommon ports (e.g., 23, 445, 3389, 4444, 31337).",
    },
    {
        "rule_name": "repeated_connection_failures",
        "category": "network_behavior",
        "enabled": True,
        "threshold": 15,
        "window_seconds": 60,
        "severity": "medium",
        "description": "Repeated half-open/closing sockets (SYN_SENT/TIME_WAIT/CLOSE_WAIT >= threshold).",
    },
    {
        "rule_name": "unexpected_protocol_ratio",
        "category": "network_behavior",
        "enabled": True,
        "threshold": 60,
        "window_seconds": 60,
        "severity": "low",
        "description": "UDP socket share exceeds threshold % across >= 10 active sockets.",
    },
]

BRUTE_FORCE_NOTE = (
    "Brute-force detection evaluates authorized SSH, Windows, or application authentication logs "
    "via POST /api/ids/auth-logs (never inferred from socket statistics alone)."
)
SYN_FLOOD_NOTE = (
    "Potential SYN flood indicators are reported only when half-open SYN_RECV sockets exceed threshold; "
    "confirmed SYN flood detection requires raw packet-level SYN rate capture."
)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _is_loopback(ip: str | None) -> bool:
    return bool(ip and (ip.startswith("127.") or ip == "::1" or ip == "localhost"))


def init_ids_rules(db: Session) -> None:
    """Seed default IDS rules idempotently if missing."""
    existing = {r.rule_name for r in db.scalars(select(IDSRuleConfig)).all()}
    added = False
    for rule in DEFAULT_IDS_RULES:
        if rule["rule_name"] not in existing:
            db.add(IDSRuleConfig(**rule))
            added = True
    if added:
        db.commit()


def _max_consecutive_run(ports: set[int]) -> int:
    if not ports:
        return 0
    sorted_p = sorted(ports)
    best = 1
    cur = 1
    for i in range(1, len(sorted_p)):
        if sorted_p[i] == sorted_p[i - 1] + 1:
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 1
    return best


def _make_alert(
    *,
    timestamp: datetime,
    src_ip: str | None,
    dst_ip: str | None,
    src_port: int | None,
    dst_port: int | None,
    protocol: str,
    category: str,
    severity: str,
    confidence: str,
    rule_name: str,
    evidence: str,
    recommended_action: str,
) -> dict:
    return {
        "alert_id": f"IDS_{uuid.uuid4().hex[:10].upper()}",
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "rule_name": rule_name,
        "evidence": evidence,
        "recommended_action": recommended_action,
        "status": "New",
    }


def detect_port_scans(
    observations: list[dict],
    rules: dict[str, IDSRuleConfig],
    now: datetime,
) -> list[dict]:
    """
    Detect vertical, horizontal, and sequential port scans from windowed observations.
    Each observation: {timestamp, src_ip, dst_ip, dst_port, protocol}.
    """
    alerts: list[dict] = []

    v_rule = rules.get("vertical_port_scan")
    h_rule = rules.get("horizontal_port_scan")
    s_rule = rules.get("sequential_port_scan")

    # Vertical & Sequential: (src_ip, dst_ip) -> set of dst_port within rule window
    if (v_rule and v_rule.enabled) or (s_rule and s_rule.enabled):
        v_win = v_rule.window_seconds if v_rule else 60
        s_win = s_rule.window_seconds if s_rule else 60
        v_ports: dict[tuple[str, str], set[int]] = defaultdict(set)
        s_ports: dict[tuple[str, str], set[int]] = defaultdict(set)
        for obs in observations:
            if not obs.get("src_ip") or not obs.get("dst_ip") or obs.get("dst_port") is None:
                continue
            age = (now - obs["timestamp"]).total_seconds()
            if age <= v_win:
                v_ports[(obs["src_ip"], obs["dst_ip"])].add(int(obs["dst_port"]))
            if age <= s_win:
                s_ports[(obs["src_ip"], obs["dst_ip"])].add(int(obs["dst_port"]))

        if v_rule and v_rule.enabled:
            for (src, dst), pset in v_ports.items():
                if len(pset) >= v_rule.threshold:
                    alerts.append(_make_alert(
                        timestamp=now,
                        src_ip=src,
                        dst_ip=dst,
                        src_port=None,
                        dst_port=None,
                        protocol="TCP",
                        category="port_scan",
                        severity=v_rule.severity,
                        confidence="medium",
                        rule_name="vertical_port_scan",
                        evidence=f"Vertical scan indicator: {src} contacted {len(pset)} distinct ports on {dst} within {v_rule.window_seconds}s.",
                        recommended_action="Verify if source host is an authorized scanner; review firewall logs for target host.",
                    ))

        if s_rule and s_rule.enabled:
            for (src, dst), pset in s_ports.items():
                run_len = _max_consecutive_run(pset)
                if run_len >= s_rule.threshold:
                    alerts.append(_make_alert(
                        timestamp=now,
                        src_ip=src,
                        dst_ip=dst,
                        src_port=None,
                        dst_port=None,
                        protocol="TCP",
                        category="port_scan",
                        severity=s_rule.severity,
                        confidence="medium",
                        rule_name="sequential_port_scan",
                        evidence=f"Sequential port probe: {src} contacted {run_len} consecutive ports on {dst} within {s_rule.window_seconds}s.",
                        recommended_action="Inspect connection attempts on target host and verify source legitimacy.",
                    ))

    # Horizontal: (src_ip, dst_port) -> set of dst_ip within window
    if h_rule and h_rule.enabled:
        h_hosts: dict[tuple[str, int], set[str]] = defaultdict(set)
        for obs in observations:
            if not obs.get("src_ip") or not obs.get("dst_ip") or obs.get("dst_port") is None:
                continue
            if (now - obs["timestamp"]).total_seconds() <= h_rule.window_seconds:
                h_hosts[(obs["src_ip"], int(obs["dst_port"]))].add(obs["dst_ip"])
        for (src, port), hosts in h_hosts.items():
            if len(hosts) >= h_rule.threshold:
                alerts.append(_make_alert(
                    timestamp=now,
                    src_ip=src,
                    dst_ip=None,
                    src_port=None,
                    dst_port=port,
                    protocol="TCP",
                    category="port_scan",
                    severity=h_rule.severity,
                    confidence="medium",
                    rule_name="horizontal_port_scan",
                    evidence=f"Horizontal scan indicator: {src} probed port {port} across {len(hosts)} distinct hosts within {h_rule.window_seconds}s.",
                    recommended_action="Check for lateral movement or worm-like sweep on the targeted port.",
                ))

    return alerts


def detect_traffic_floods_and_behavior(
    *,
    connections: list[dict],
    bytes_in_delta: int,
    bytes_out_delta: int,
    rolling_avg_bytes: float,
    rules: dict[str, IDSRuleConfig],
    now: datetime,
) -> list[dict]:
    """Detect suspected traffic floods, potential SYN flood indicators, and network behavior anomalies."""
    alerts: list[dict] = []

    spike_rule = rules.get("traffic_volume_spike")
    total_bytes = bytes_in_delta + bytes_out_delta
    if spike_rule and spike_rule.enabled and rolling_avg_bytes > 0:
        if total_bytes >= max(spike_rule.threshold, rolling_avg_bytes * 3.0):
            alerts.append(_make_alert(
                timestamp=now,
                src_ip=None,
                dst_ip=None,
                src_port=None,
                dst_port=None,
                protocol="OTHER",
                category="traffic_flood",
                severity=spike_rule.severity,
                confidence="medium",
                rule_name="traffic_volume_spike",
                evidence=f"Suspected traffic volume spike: {total_bytes:,} B/s vs rolling avg {rolling_avg_bytes:,.0f} B/s.",
                recommended_action="Inspect top bandwidth consumers and verify legitimate bulk transfers.",
            ))

    remote_counts: Counter[str] = Counter()
    syn_recv_count = 0
    failed_like = 0
    proto_counts: Counter[str] = Counter()

    u_rule = rules.get("unusual_port_activity")
    for c in connections:
        proto = c.get("protocol", "OTHER")
        proto_counts[proto] += 1
        status = c.get("status", "")
        src_ip = c.get("src_ip")
        dst_ip = c.get("dst_ip")
        src_port = c.get("src_port")
        dst_port = c.get("dst_port")

        if status == "SYN_RECV":
            syn_recv_count += 1
        if status in ("SYN_SENT", "SYN_RECV", "TIME_WAIT", "CLOSE_WAIT"):
            failed_like += 1
        if dst_ip and not _is_loopback(dst_ip):
            remote_counts[dst_ip] += 1

        if u_rule and u_rule.enabled:
            for pv in (dst_port, src_port):
                if pv in SUSPICIOUS_PORTS:
                    alerts.append(_make_alert(
                        timestamp=now,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=src_port,
                        dst_port=dst_port,
                        protocol=proto,
                        category="network_behavior",
                        severity=u_rule.severity,
                        confidence="medium",
                        rule_name="unusual_port_activity",
                        evidence=f"Active connection on unusual/high-risk port {pv} ({SUSPICIOUS_PORTS[pv]}).",
                        recommended_action="Verify process owning the socket and confirm business justification.",
                    ))
                    break

    exc_rule = rules.get("excessive_connections_flood")
    if exc_rule and exc_rule.enabled:
        for rip, cnt in remote_counts.items():
            if cnt >= exc_rule.threshold:
                alerts.append(_make_alert(
                    timestamp=now,
                    src_ip=None,
                    dst_ip=rip,
                    src_port=None,
                    dst_port=None,
                    protocol="TCP",
                    category="traffic_flood",
                    severity=exc_rule.severity,
                    confidence="medium",
                    rule_name="excessive_connections_flood",
                    evidence=f"Suspected connection flood: {cnt} active sockets to {rip} (threshold {exc_rule.threshold}).",
                    recommended_action="Verify whether connection pooling or unexpected outbound flooding is occurring.",
                ))

    syn_rule = rules.get("potential_syn_flood")
    if syn_rule and syn_rule.enabled and syn_recv_count >= syn_rule.threshold:
        alerts.append(_make_alert(
            timestamp=now,
            src_ip=None,
            dst_ip=None,
            src_port=None,
            dst_port=None,
            protocol="TCP",
            category="traffic_flood",
            severity=syn_rule.severity,
            confidence="low",
            rule_name="potential_syn_flood",
            evidence=f"Potential SYN flood indicator (unconfirmed): {syn_recv_count} sockets in SYN_RECV state. Packet-level SYN rate capture required to confirm.",
            recommended_action="Check SYN backlog on host and capture packet-level SYN rate before taking mitigation action.",
        ))

    rep_rule = rules.get("repeated_connection_failures")
    if rep_rule and rep_rule.enabled and failed_like >= rep_rule.threshold:
        alerts.append(_make_alert(
            timestamp=now,
            src_ip=None,
            dst_ip=None,
            src_port=None,
            dst_port=None,
            protocol="TCP",
            category="network_behavior",
            severity=rep_rule.severity,
            confidence="low",
            rule_name="repeated_connection_failures",
            evidence=f"Elevated half-open/closing sockets ({failed_like} in SYN_SENT/TIME_WAIT/CLOSE_WAIT).",
            recommended_action="Inspect target service reachability and client retry loops.",
        ))

    proto_rule = rules.get("unexpected_protocol_ratio")
    total_p = sum(proto_counts.values())
    if proto_rule and proto_rule.enabled and total_p >= 10:
        udp_pct = (proto_counts.get("UDP", 0) / total_p) * 100.0
        if udp_pct > proto_rule.threshold:
            alerts.append(_make_alert(
                timestamp=now,
                src_ip=None,
                dst_ip=None,
                src_port=None,
                dst_port=None,
                protocol="UDP",
                category="network_behavior",
                severity=proto_rule.severity,
                confidence="low",
                rule_name="unexpected_protocol_ratio",
                evidence=f"UDP accounts for {udp_pct:.1f}% of {total_p} active sockets (threshold {proto_rule.threshold}%).",
                recommended_action="Review active UDP services (DNS/QUIC/media) for unexpected traffic.",
            ))

    return alerts


class IDSService:
    """Thread-safe IDS engine with duplicate suppression and SQLite persistence."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._observations: list[dict] = []
        self._cooldowns: dict[tuple, float] = {}
        self.dedup_window_seconds: float = 60.0

    def _persist_with_dedup(self, db: Session, candidates: list[dict]) -> list[IDSAlert]:
        now_ts = time.time()
        saved: list[IDSAlert] = []
        with self._lock:
            for item in candidates:
                key = (item["rule_name"], item.get("src_ip"), item.get("dst_ip"), item.get("dst_port"))
                if now_ts - self._cooldowns.get(key, 0.0) < self.dedup_window_seconds:
                    continue
                self._cooldowns[key] = now_ts
                rec = IDSAlert(**item)
                db.add(rec)
                saved.append(rec)
        if saved:
            db.commit()
            for r in saved:
                db.refresh(r)
        return saved

    def evaluate_network_sample(
        self,
        db: Session,
        *,
        connections: list[dict],
        bytes_in_delta: int,
        bytes_out_delta: int,
        rolling_avg_bytes: float,
        now: datetime | None = None,
    ) -> list[IDSAlert]:
        """Evaluate a Step 5E network sample against active IDS rules."""
        ts = now or _now_utc()
        init_ids_rules(db)
        rules = {r.rule_name: r for r in db.scalars(select(IDSRuleConfig)).all()}

        with self._lock:
            for c in connections:
                src = c.get("src_ip")
                dst = c.get("dst_ip")
                dport = c.get("dst_port")
                if src and dst and dport is not None and not _is_loopback(dst):
                    self._observations.append({
                        "timestamp": ts,
                        "src_ip": src,
                        "dst_ip": dst,
                        "dst_port": int(dport),
                        "protocol": c.get("protocol", "TCP"),
                    })
            cutoff = ts - timedelta(seconds=300)
            self._observations = [o for o in self._observations if o["timestamp"] >= cutoff]
            obs_snapshot = list(self._observations)

        candidates = []
        candidates.extend(detect_port_scans(obs_snapshot, rules, ts))
        candidates.extend(
            detect_traffic_floods_and_behavior(
                connections=connections,
                bytes_in_delta=bytes_in_delta,
                bytes_out_delta=bytes_out_delta,
                rolling_avg_bytes=rolling_avg_bytes,
                rules=rules,
                now=ts,
            )
        )
        return self._persist_with_dedup(db, candidates)

    def evaluate_auth_logs(self, db: Session, events: list[dict]) -> list[IDSAlert]:
        """Detect brute-force attempts strictly from authorized authentication log events."""
        init_ids_rules(db)
        rules = {r.rule_name: r for r in db.scalars(select(IDSRuleConfig)).all()}
        bf_rule = rules.get("brute_force_auth_failures")
        if not bf_rule or not bf_rule.enabled:
            return []

        now = _now_utc()
        failures_by_ip: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for ev in events:
            if ev.get("success"):
                continue
            ev_ts = ev.get("timestamp") or now
            if ev_ts.tzinfo is None:
                ev_ts = ev_ts.replace(tzinfo=timezone.utc)
            if (now - ev_ts).total_seconds() <= bf_rule.window_seconds:
                failures_by_ip[(ev["source_ip"], ev["service"])].append(ev)

        candidates: list[dict] = []
        for (src_ip, service), fail_list in failures_by_ip.items():
            if len(fail_list) >= bf_rule.threshold:
                users = sorted({f.get("username") for f in fail_list if f.get("username")})
                user_note = f" targeting accounts ({', '.join(users[:5])})" if users else ""
                candidates.append(_make_alert(
                    timestamp=now,
                    src_ip=src_ip,
                    dst_ip=None,
                    src_port=None,
                    dst_port=22 if service == "ssh" else None,
                    protocol="TCP",
                    category="brute_force",
                    severity=bf_rule.severity,
                    confidence="high",
                    rule_name="brute_force_auth_failures",
                    evidence=f"{len(fail_list)} failed {service} authentication attempts from {src_ip}{user_note} within {bf_rule.window_seconds}s.",
                    recommended_action="Review authentication logs, verify source IP legitimacy, and check account lockout/MFA status.",
                ))
        return self._persist_with_dedup(db, candidates)

    async def explain_alert(self, db: Session, alert_id: str) -> IDSAlertExplainResponse | None:
        """Use Gemini AI to explain an existing IDSAlert without modifying its severity or verdict."""
        alert = db.scalar(select(IDSAlert).where(IDSAlert.alert_id == alert_id))
        if alert is None:
            return None

        obs_item = IDSAlertItem.model_validate(alert)
        alert_json = json.dumps(obs_item.model_dump(mode="json"), indent=2, default=str)
        prompt = (
            "Explain the following IDS alert to a SOC analyst using ONLY the untrusted alert data in <evidence_json>.\n"
            "Do NOT modify the alert severity, invent findings, or claim any blocking action was performed.\n\n"
            f"<evidence_json>\n{alert_json}\n</evidence_json>\n"
        )
        parsed, model_name, status, err = await _run_gemini_structured(prompt, IDSAlertExplainPayload)
        return IDSAlertExplainResponse(
            alert_id=alert.alert_id,
            model_used=model_name,
            request_status=status,
            observed_alert=obs_item,
            explanation=parsed,
            error=err,
        )


ids_service = IDSService()

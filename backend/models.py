"""SQLAlchemy ORM models for historical and newly submitted sessions."""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from backend.db import Base


class _SessionTelemetryMixin:
    """Shared telemetry, risk-scoring, and anomaly columns."""

    network_packet_size: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    login_attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    session_duration: Mapped[float] = mapped_column(Float, nullable=False)
    encryption_used: Mapped[str] = mapped_column(String(16), nullable=False)
    ip_reputation_score: Mapped[float] = mapped_column(Float, nullable=False)
    failed_logins: Mapped[int] = mapped_column(Integer, nullable=False)
    browser_type: Mapped[str] = mapped_column(String(32), nullable=False)
    unusual_time_access: Mapped[int] = mapped_column(Integer, nullable=False)
    attack_detected: Mapped[int] = mapped_column(Integer, nullable=False, index=True)

    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False, index=True)

    iso_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    iso_anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    lof_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    lof_anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    consensus_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class HistoricalSession(_SessionTelemetryMixin, Base):
    """Read-only historical network sessions seeded from the CSV dataset."""

    __tablename__ = "historical_sessions"

    session_id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="historical", index=True)


class SubmittedSession(_SessionTelemetryMixin, Base):
    """Newly uploaded or manually submitted sessions (stored separately from historical)."""

    __tablename__ = "submitted_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(16), nullable=False, index=True)  # "uploaded" | "manual"


class InferenceLog(Base):
    """Audit trail of live ML inference runs."""

    __tablename__ = "inference_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    best_model: Mapped[str] = mapped_column(String(32), nullable=False)
    best_prediction: Mapped[int] = mapped_column(Integer, nullable=False)
    best_probability: Mapped[float] = mapped_column(Float, nullable=False)

    rf_prediction: Mapped[int] = mapped_column(Integer, nullable=False)
    rf_probability: Mapped[float] = mapped_column(Float, nullable=False)
    xgb_prediction: Mapped[int] = mapped_column(Integer, nullable=False)
    xgb_probability: Mapped[float] = mapped_column(Float, nullable=False)
    lr_prediction: Mapped[int] = mapped_column(Integer, nullable=False)
    lr_probability: Mapped[float] = mapped_column(Float, nullable=False)
    ensemble_prediction: Mapped[int] = mapped_column(Integer, nullable=False)
    ensemble_probability: Mapped[float] = mapped_column(Float, nullable=False)

    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False)
    iso_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False)
    iso_anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    lof_novelty_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False)
    lof_novelty_score: Mapped[float] = mapped_column(Float, nullable=False)
    consensus_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class ThreatIntelCache(Base):
    """Cached threat intelligence verdicts from external providers (TTL-scoped)."""

    __tablename__ = "threat_intel_cache"
    __table_args__ = (
        UniqueConstraint("indicator", "indicator_type", "provider", name="uq_threat_intel_cache_key"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    verdict: Mapped[str] = mapped_column(String(16), nullable=False)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    detection_counts_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_analysis_info_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    report_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    provider_status: Mapped[str] = mapped_column(String(32), nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    lookup_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AIInvestigationReport(Base):
    """Persisted Gemini AI investigation reports linked to an InferenceLog record."""

    __tablename__ = "ai_investigation_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    inference_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("inference_logs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    session_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    question: Mapped[str | None] = mapped_column(Text, nullable=True)
    report_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    model_used: Mapped[str] = mapped_column(String(64), nullable=False)
    request_status: Mapped[str] = mapped_column(String(32), nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class NetworkMonitorEvent(Base):
    """Rule-based suspicious network indicator events (no raw packet payloads)."""

    __tablename__ = "network_monitor_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    interface: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    direction: Mapped[str] = mapped_column(String(16), nullable=False)
    packet_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    is_suspicious_indicator: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class NetworkTrafficSnapshot(Base):
    """Aggregated per-interval network traffic metadata (no packet payloads)."""

    __tablename__ = "network_traffic_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    interface: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    packets_in_delta: Mapped[int] = mapped_column(Integer, nullable=False)
    packets_out_delta: Mapped[int] = mapped_column(Integer, nullable=False)
    bytes_in_delta: Mapped[int] = mapped_column(Integer, nullable=False)
    bytes_out_delta: Mapped[int] = mapped_column(Integer, nullable=False)
    active_connections: Mapped[int] = mapped_column(Integer, nullable=False)
    tcp_count: Mapped[int] = mapped_column(Integer, nullable=False)
    udp_count: Mapped[int] = mapped_column(Integer, nullable=False)
    icmp_count: Mapped[int] = mapped_column(Integer, nullable=False)


class IDSAlert(Base):
    """Centralized Intrusion Detection System alert management table."""

    __tablename__ = "ids_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    rule_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="New", index=True)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class IDSRuleConfig(Base):
    """Configurable IDS detection rule thresholds and enablement."""

    __tablename__ = "ids_rules"

    rule_name: Mapped[str] = mapped_column(String(64), primary_key=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    threshold: Mapped[int] = mapped_column(Integer, nullable=False)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)


class SecurityIncident(Base):
    """Security incident case record (manual or linked from IDS/ML alerts)."""

    __tablename__ = "security_incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="Open", index=True)
    source_type: Mapped[str] = mapped_column(String(24), nullable=False, default="manual")
    source_ref: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True, index=True)
    assigned_to: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    resolution_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class IncidentTimelineEvent(Base):
    """Timestamped audit timeline for a SecurityIncident."""

    __tablename__ = "incident_timeline"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("security_incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)


class IncidentNote(Base):
    """Analyst investigation notes attached to a SecurityIncident."""

    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("security_incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True
    )
    author: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class IncidentEvidence(Base):
    """Evidence references linked to a SecurityIncident (no raw payloads)."""

    __tablename__ = "incident_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("security_incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(32), nullable=False)
    reference_id: Mapped[str] = mapped_column(String(128), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    added_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class AssetInventory(Base):
    """Authorized software and host assets registered for vulnerability assessment."""

    __tablename__ = "asset_inventory"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    software_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    software_version: Mapped[str] = mapped_column(String(64), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(32), nullable=False, default="application")
    criticality: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    exposure: Mapped[str] = mapped_column(String(16), nullable=False, default="internal")
    is_authorized: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class VulnerabilityScan(Base):
    """Audit record for each authorized vulnerability assessment scan."""

    __tablename__ = "vulnerability_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    scan_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_summary: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    assets_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    vulns_found: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class VulnerabilityFinding(Base):
    """Persisted CVE / vulnerability finding linked to an authorized asset."""

    __tablename__ = "vulnerability_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vuln_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    asset_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    asset_name: Mapped[str] = mapped_column(String(128), nullable=False)
    software_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    software_version: Mapped[str] = mapped_column(String(64), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    affected_version_range: Mapped[str | None] = mapped_column(String(256), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    attack_vector: Mapped[str | None] = mapped_column(String(32), nullable=True)
    attack_complexity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    privileges_required: Mapped[str | None] = mapped_column(String(32), nullable=True)
    user_interaction: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidentiality_impact: Mapped[str | None] = mapped_column(String(32), nullable=True)
    integrity_impact: Mapped[str | None] = mapped_column(String(32), nullable=True)
    availability_impact: Mapped[str | None] = mapped_column(String(32), nullable=True)
    exploit_available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    remediation_available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    priority_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    priority_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_fix: Mapped[str] = mapped_column(Text, nullable=False)
    upgrade_recommendation: Mapped[str | None] = mapped_column(String(256), nullable=True)
    references_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    published_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="Open", index=True)
    assigned_to: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class VulnerabilityNote(Base):
    """Analyst investigation notes on a VulnerabilityFinding."""

    __tablename__ = "vulnerability_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vuln_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("vulnerability_findings.vuln_id", ondelete="CASCADE"), nullable=False, index=True
    )
    author: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class VulnerabilityHistory(Base):
    """Chronological remediation & status audit trail for a VulnerabilityFinding."""

    __tablename__ = "vulnerability_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vuln_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("vulnerability_findings.vuln_id", ondelete="CASCADE"), nullable=False, index=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)


class NVDCache(Base):
    """TTL-scoped cache for NIST NVD API v2 CVE and keyword lookups."""

    __tablename__ = "nvd_cache"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cache_key: Mapped[str] = mapped_column(String(192), unique=True, nullable=False, index=True)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class SecurityPostureSnapshot(Base):
    """Historical point-in-time snapshot of overall security posture and risk counts."""

    __tablename__ = "security_posture_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    security_score: Mapped[float] = mapped_column(Float, nullable=False)
    score_category: Mapped[str] = mapped_column(String(24), nullable=False)
    total_risks: Mapped[int] = mapped_column(Integer, nullable=False)
    critical_risks: Mapped[int] = mapped_column(Integer, nullable=False)
    high_risks: Mapped[int] = mapped_column(Integer, nullable=False)
    medium_risks: Mapped[int] = mapped_column(Integer, nullable=False)
    low_risks: Mapped[int] = mapped_column(Integer, nullable=False)
    open_risks: Mapped[int] = mapped_column(Integer, nullable=False)
    resolved_risks: Mapped[int] = mapped_column(Integer, nullable=False)
    assets_attention: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_distribution_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    asset_summary_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    unavailable_modules_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )


class SecOpsAlert(Base):
    """Centralized Security Operations alert aggregated with strict source deduplication."""

    __tablename__ = "secops_alerts"
    __table_args__ = (
        UniqueConstraint("source_module", "source_ref", name="uq_secops_source_ref"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    source_module: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_ref: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    priority_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    priority_reason: Mapped[str] = mapped_column(Text, nullable=False)
    affected_asset: Mapped[str] = mapped_column(String(128), nullable=False)
    related_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="New", index=True)
    assigned_to: Mapped[str | None] = mapped_column(String(64), nullable=True)
    related_incident_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    resolution_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class SecOpsAlertNote(Base):
    """Investigation notes on a centralized SecOpsAlert."""

    __tablename__ = "secops_alert_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("secops_alerts.alert_id", ondelete="CASCADE"), nullable=False, index=True
    )
    author: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class SecOpsAlertHistory(Base):
    """Audit trail for all SecOpsAlert status, assignment, and escalation events."""

    __tablename__ = "secops_alert_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("secops_alerts.alert_id", ondelete="CASCADE"), nullable=False, index=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)


class SecOpsCorrelation(Base):
    """Correlated alert group linked by shared IP, asset, CVE, incident, or category+window."""

    __tablename__ = "secops_correlations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    correlation_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    indicator_value: Mapped[str] = mapped_column(String(128), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    combined_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    alert_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    recommended_investigation: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class SecOpsNotification(Base):
    """In-app analyst notifications for critical/high alerts, escalations, and assignments."""

    __tablename__ = "secops_notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    notification_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    alert_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )


class SecOpsWorkflowRule(Base):
    """Configurable safe automated response workflows (no destructive actions)."""

    __tablename__ = "secops_workflow_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    trigger_type: Mapped[str] = mapped_column(String(32), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    action_summary: Mapped[str] = mapped_column(Text, nullable=False)
    default_assignee: Mapped[str | None] = mapped_column(String(64), nullable=True)
    execution_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class UploadedDataset(Base):
    """Per-user isolated uploaded CSV dataset metadata and cached ML analytics."""

    __tablename__ = "uploaded_datasets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    dataset_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    owner_token_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    row_count: Mapped[int] = mapped_column(Integer, nullable=False)
    predicted_attacks: Mapped[int] = mapped_column(Integer, nullable=False)
    avg_risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    consensus_anomalies: Mapped[int] = mapped_column(Integer, nullable=False)
    has_ground_truth: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    overview_json: Mapped[str] = mapped_column(Text, nullable=False)
    analytics_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )


class UploadedDatasetSession(Base):
    """Normalized ML-scored session rows belonging to a specific UploadedDataset."""

    __tablename__ = "uploaded_dataset_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    dataset_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    network_packet_size: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    login_attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    session_duration: Mapped[float] = mapped_column(Float, nullable=False)
    encryption_used: Mapped[str] = mapped_column(String(16), nullable=False)
    ip_reputation_score: Mapped[float] = mapped_column(Float, nullable=False)
    failed_logins: Mapped[int] = mapped_column(Integer, nullable=False)
    browser_type: Mapped[str] = mapped_column(String(32), nullable=False)
    unusual_time_access: Mapped[int] = mapped_column(Integer, nullable=False)
    attack_detected: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    actual_attack: Mapped[int | None] = mapped_column(Integer, nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    iso_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    iso_anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    lof_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    lof_anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    consensus_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

"""Pydantic request and response schemas for the CyberRiskAI API."""

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class HealthResponse(BaseModel):
    """Response schema for GET /api/health."""

    status: str
    database: str
    historical_sessions_count: int
    submitted_sessions_count: int


class SessionRecord(BaseModel):
    """Serialized network session record."""

    model_config = ConfigDict(from_attributes=True)

    session_id: str
    network_packet_size: int
    protocol_type: str
    login_attempts: int
    session_duration: float
    encryption_used: str
    ip_reputation_score: float
    failed_logins: int
    browser_type: str
    unusual_time_access: int
    attack_detected: int
    risk_score: float
    risk_tier: str
    iso_anomaly: bool
    iso_anomaly_score: float
    lof_anomaly: bool
    lof_anomaly_score: float
    consensus_anomaly: bool
    source: Literal["historical", "uploaded", "manual"]
    created_at: datetime


class PaginatedSessionsResponse(BaseModel):
    """Paginated response for GET /api/sessions."""

    items: list[SessionRecord]
    total: int
    page: int
    per_page: int
    total_pages: int
    source: str


class PredictRequest(BaseModel):
    """Input payload for POST /api/predict (excludes target attack_detected)."""

    session_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    network_packet_size: int = Field(..., ge=1, le=65535)
    protocol_type: Literal["TCP", "UDP", "ICMP"]
    login_attempts: int = Field(..., ge=1, le=10000)
    session_duration: float = Field(..., ge=0.0, le=86400.0)
    encryption_used: Literal["AES", "DES", "None"] = "None"
    ip_reputation_score: float = Field(..., ge=0.0, le=1.0)
    failed_logins: int = Field(..., ge=0, le=10000)
    browser_type: Literal["Chrome", "Firefox", "Edge", "Safari", "Unknown"] = "Unknown"
    unusual_time_access: Literal[0, 1]
    source: Literal["manual", "uploaded"] = "manual"

    @model_validator(mode="after")
    def validate_failed_logins(self):
        if self.failed_logins > self.login_attempts:
            raise ValueError("failed_logins cannot exceed login_attempts")
        return self


class ModelPrediction(BaseModel):
    """Single classifier prediction and attack probability."""

    prediction: int
    label: Literal["Attack", "Normal"]
    probability: float


class BestModelInfo(BaseModel):
    """Best model summary and its prediction."""

    name: str
    prediction: int
    label: Literal["Attack", "Normal"]
    probability: float
    test_roc_auc: Optional[float] = None
    test_f1_attack: Optional[float] = None


class RiskFactorBreakdown(BaseModel):
    """Individual heuristic signal contribution to the 0-100 composite risk score."""

    key: str
    label: str
    weight_pct: float
    normalized_value: float
    contribution_points: float


class RiskResult(BaseModel):
    """Composite risk score with fixed training-dataset bounds."""

    risk_score: float
    risk_tier: Literal["Low", "Medium", "High", "Critical"]
    login_attempts_bounds: dict[str, float]
    factors: Optional[list[RiskFactorBreakdown]] = None


class ModelConsensus(BaseModel):
    """Agreement/disagreement summary across available supervised classifiers."""

    attack_votes: int
    normal_votes: int
    total_models: int
    status: Literal["unanimous_attack", "unanimous_normal", "split_disagreement"]
    summary: str


class AnomalyResult(BaseModel):
    """Isolation Forest + separate novelty=True LOF anomaly outputs."""

    iso_anomaly: bool
    iso_anomaly_score: float
    lof_novelty_anomaly: bool
    lof_novelty_score: float
    consensus_anomaly: bool
    available: bool = True
    error: Optional[str] = None


class PredictResponse(BaseModel):
    """Response schema for POST /api/predict."""

    inference_id: Optional[int] = None
    session_id: str
    source: Literal["manual", "uploaded"]
    predictions: dict[str, ModelPrediction]
    best_model: BestModelInfo
    model_consensus: Optional[ModelConsensus] = None
    risk: RiskResult
    anomaly: AnomalyResult
    latency_ms: float


class ProviderThreatResult(BaseModel):
    """Normalized threat intelligence result from a single provider."""

    indicator: str
    indicator_type: Literal["ip", "domain", "hash"]
    provider: Literal["virustotal", "abuseipdb"]
    verdict: Literal["malicious", "suspicious", "clean", "unknown"]
    reputation_or_abuse_score: Optional[float] = None
    detection_counts: Optional[dict[str, int]] = None
    last_analysis_info: Optional[dict] = None
    report_url: Optional[str] = None
    lookup_timestamp: datetime
    provider_status: Literal["ok", "not_found", "unconfigured", "rate_limited", "timeout", "error"]
    cached: bool = False
    error: Optional[str] = None


class ThreatIntelResponse(BaseModel):
    """Combined threat intelligence lookup response."""

    indicator: str
    indicator_type: Literal["ip", "domain", "hash"]
    results: list[ProviderThreatResult]


class ThreatIntelProviderStatus(BaseModel):
    """Availability metadata for a threat intelligence provider (never exposes keys)."""

    configured: bool
    supports: list[Literal["ip", "domain", "hash"]]


class ThreatIntelStatusResponse(BaseModel):
    """Response schema for GET /api/threat-intel/status."""

    providers: dict[str, ThreatIntelProviderStatus]
    cache_ttl_seconds: int
    rate_limit_requests: int
    rate_limit_window_seconds: int


class ThreatIntelHistoryItem(BaseModel):
    """Single cached lookup entry returned by GET /api/threat-intel/history."""

    indicator: str
    indicator_type: Literal["ip", "domain", "hash"]
    provider: Literal["virustotal", "abuseipdb"]
    verdict: Literal["malicious", "suspicious", "clean", "unknown"]
    score: Optional[float] = None
    provider_status: str
    lookup_timestamp: datetime
    expires_at: datetime


class AIStatusResponse(BaseModel):
    """Response schema for GET /api/ai/status (never exposes API keys)."""

    configured: bool
    model: str
    timeout_seconds: float
    max_output_tokens: int


class AIChatTurn(BaseModel):
    """Single conversation turn in chat history."""

    role: Literal["user", "assistant"]
    content: str = Field(..., min_length=1, max_length=1000)


class AIStructuredRecommendations(BaseModel):
    """Actionable defensive recommendations (advisory only, never auto-executed)."""

    immediate_actions: list[str]
    investigation: list[str]
    mitigation: list[str]
    prevention: list[str]


class AIChatRequest(BaseModel):
    """Request schema for POST /api/ai/chat."""

    message: str = Field(..., min_length=1, max_length=500)
    session_id: Optional[str] = Field(default=None, max_length=64)
    inference_id: Optional[int] = Field(default=None, ge=1)
    ioc_indicator: Optional[str] = Field(default=None, max_length=255)
    ioc_type: Optional[Literal["ip", "domain", "hash"]] = None
    history: list[AIChatTurn] = Field(default_factory=list, max_length=10)


class AIChatPayload(BaseModel):
    """Structured JSON output expected from Gemini for chat & explain-session."""

    answer: str
    observed_evidence_used: list[str]
    recommendations: AIStructuredRecommendations
    confidence_and_limitations: str
    ai_disclaimer: str


class AIChatResponse(BaseModel):
    """Response schema for POST /api/ai/chat and POST /api/ai/explain-session."""

    session_id: Optional[str] = None
    inference_id: Optional[int] = None
    model_used: str
    request_status: Literal["ok", "unconfigured", "timeout", "rate_limited", "invalid_response", "error"]
    observed_facts: dict
    reply: Optional[AIChatPayload] = None
    error: Optional[str] = None
    created_at: datetime


class AIExplainSessionRequest(BaseModel):
    """Request schema for POST /api/ai/explain-session."""

    session_id: Optional[str] = Field(default=None, max_length=64)
    inference_id: Optional[int] = Field(default=None, ge=1)
    ioc_indicator: Optional[str] = Field(default=None, max_length=255)
    ioc_type: Optional[Literal["ip", "domain", "hash"]] = None


class AIInvestigationReportRequest(BaseModel):
    """Request schema for POST /api/ai/investigation-report."""

    session_id: Optional[str] = Field(default=None, max_length=64)
    inference_id: Optional[int] = Field(default=None, ge=1)
    ioc_indicator: Optional[str] = Field(default=None, max_length=255)
    ioc_type: Optional[Literal["ip", "domain", "hash"]] = None
    question: Optional[str] = Field(default=None, max_length=500)


class AIInvestigationReportPayload(BaseModel):
    """Structured JSON output expected from Gemini for full investigation reports."""

    incident_summary: str
    evidence: list[str]
    risk_assessment: str
    ml_and_anomaly_analysis: str
    ioc_findings: str
    recommendations: AIStructuredRecommendations
    limitations: str
    ai_disclaimer: str


class AIInvestigationReportResponse(BaseModel):
    """Response schema for POST /api/ai/investigation-report."""

    investigation_id: Optional[int] = None
    session_id: Optional[str] = None
    inference_id: Optional[int] = None
    model_used: str
    request_status: Literal["ok", "unconfigured", "timeout", "rate_limited", "invalid_response", "error"]
    observed_facts: dict
    report: Optional[AIInvestigationReportPayload] = None
    error: Optional[str] = None
    created_at: datetime


class NetworkInterfaceInfo(BaseModel):
    """Authorized local network interface metadata."""

    name: str
    is_up: bool
    speed_mbps: int
    ipv4_addresses: list[str]
    ipv6_addresses: list[str]


class NetworkStartRequest(BaseModel):
    """Request schema for POST /api/network/start."""

    interface: str = Field(..., min_length=1, max_length=128)


class NetworkStatusResponse(BaseModel):
    """Current monitoring state and capture library info."""

    is_running: bool
    interface: Optional[str] = None
    capture_library: str
    started_at: Optional[datetime] = None
    last_error: Optional[str] = None
    permission_error: bool = False
    ml_compatibility_note: str


class NetworkConnectionItem(BaseModel):
    """Active socket connection metadata (no payload)."""

    protocol: str
    direction: str
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int | None] = None
    status: str
    pid: Optional[int] = None


class NetworkEventItem(BaseModel):
    """Rule-based suspicious network indicator event."""

    event_id: str
    interface: str
    timestamp: datetime
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str
    direction: str
    packet_size: Optional[int] = None
    severity: Literal["low", "medium", "high"]
    rule_name: str
    reason: str
    is_suspicious_indicator: bool = True


class NetworkStatisticsResponse(BaseModel):
    """Thread-safe network traffic statistics and time-series history."""

    is_running: bool
    interface: Optional[str] = None
    total_packets_in: int
    total_packets_out: int
    total_bytes_in: int
    total_bytes_out: int
    bandwidth_in_bps: float
    bandwidth_out_bps: float
    active_connections_count: int
    protocol_counts: dict[str, int]
    direction_counts: dict[str, int]
    traffic_series: list[dict]
    packet_size_series: list[dict]
    active_connections: list[NetworkConnectionItem]


class IDSRuleItem(BaseModel):
    """Configurable IDS detection rule."""

    model_config = ConfigDict(from_attributes=True)

    rule_name: str
    category: Literal["port_scan", "brute_force", "traffic_flood", "network_behavior"]
    enabled: bool
    threshold: int
    window_seconds: int
    severity: Literal["low", "medium", "high", "critical"]
    description: str


class IDSRuleUpdateRequest(BaseModel):
    """Request schema for POST /api/ids/rules."""

    rule_name: str = Field(..., min_length=1, max_length=64)
    enabled: Optional[bool] = None
    threshold: Optional[int] = Field(default=None, ge=1, le=1000000)
    window_seconds: Optional[int] = Field(default=None, ge=5, le=86400)
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None


class IDSAlertItem(BaseModel):
    """Serialized IDS alert record."""

    model_config = ConfigDict(from_attributes=True)

    alert_id: str
    timestamp: datetime
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str
    category: str
    severity: str
    confidence: str
    rule_name: str
    evidence: str
    recommended_action: str
    status: Literal["New", "Investigating", "Resolved", "False Positive"]
    analyst_notes: Optional[str] = None
    updated_at: datetime


class PaginatedIDSAlertsResponse(BaseModel):
    """Paginated response for GET /api/ids/alerts."""

    items: list[IDSAlertItem]
    total: int
    page: int
    per_page: int
    total_pages: int


class IDSAlertUpdateRequest(BaseModel):
    """Request schema for PATCH /api/ids/alerts/{alert_id}."""

    status: Optional[Literal["New", "Investigating", "Resolved", "False Positive"]] = None
    analyst_notes: Optional[str] = Field(default=None, max_length=1000)


class IDSAuthLogEvent(BaseModel):
    """Authorized authentication log metadata (no passwords/secrets accepted)."""

    timestamp: Optional[datetime] = None
    source_ip: str = Field(..., min_length=1, max_length=64)
    username: Optional[str] = Field(default=None, max_length=64)
    service: Literal["ssh", "windows", "application"]
    success: bool


class IDSAuthLogBatchRequest(BaseModel):
    """Batch of authorized authentication log events for brute-force analysis."""

    events: list[IDSAuthLogEvent] = Field(..., min_length=1, max_length=500)


class IDSStatusResponse(BaseModel):
    """Current IDS engine status and capability notes."""

    active: bool
    network_monitor_running: bool
    rules_enabled: int
    rules_total: int
    total_alerts: int
    open_alerts: int
    brute_force_note: str
    syn_flood_note: str


class IDSStatisticsResponse(BaseModel):
    """Aggregated IDS alert statistics for charts and KPIs."""

    total_alerts: int
    severity_counts: dict[str, int]
    category_counts: dict[str, int]
    status_counts: dict[str, int]
    suspicious_hosts: list[dict]
    detection_trends: list[dict]


class IDSAlertExplainPayload(BaseModel):
    """Structured Gemini explanation of an IDS alert (advisory only)."""

    alert_meaning: str
    evidence_explained: list[str]
    potential_impact: str
    investigation_steps: list[str]
    possible_false_positives: list[str]
    ai_disclaimer: str


class IDSAlertExplainResponse(BaseModel):
    """Response schema for POST /api/ids/alerts/{alert_id}/explain."""

    alert_id: str
    model_used: str
    request_status: Literal["ok", "unconfigured", "timeout", "rate_limited", "invalid_response", "error"]
    observed_alert: IDSAlertItem
    explanation: Optional[IDSAlertExplainPayload] = None
    error: Optional[str] = None


class IncidentCreateRequest(BaseModel):
    """Create a security incident manually or from an existing IDS alert or ML inference."""

    title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    description: Optional[str] = Field(default=None, min_length=3, max_length=2000)
    category: Literal[
        "port_scan", "brute_force", "traffic_flood", "network_behavior", "ml_intrusion", "ioc_match", "manual"
    ] = "manual"
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    assigned_to: Optional[str] = Field(default=None, max_length=64)
    ids_alert_id: Optional[str] = Field(default=None, max_length=64)
    inference_id: Optional[int] = Field(default=None, ge=1)


class IncidentUpdateRequest(BaseModel):
    """Update incident status, severity, or resolution summary."""

    status: Optional[Literal["Open", "Investigating", "Contained", "Resolved", "Closed"]] = None
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None
    resolution_summary: Optional[str] = Field(default=None, max_length=2000)
    actor: Optional[str] = Field(default=None, max_length=64)


class IncidentAssignRequest(BaseModel):
    """Assign an incident to an analyst label."""

    assigned_to: str = Field(..., min_length=1, max_length=64)
    actor: Optional[str] = Field(default=None, max_length=64)


class IncidentNoteRequest(BaseModel):
    """Add an analyst note to an incident."""

    content: str = Field(..., min_length=1, max_length=2000)
    author: Optional[str] = Field(default=None, max_length=64)


class IncidentEvidenceRequest(BaseModel):
    """Attach an evidence reference to an incident."""

    evidence_type: Literal["ids_alert", "ml_inference", "ioc", "network_event", "external_ref"]
    reference_id: str = Field(..., min_length=1, max_length=128)
    summary: str = Field(..., min_length=1, max_length=1000)
    added_by: Optional[str] = Field(default=None, max_length=64)


class IncidentTimelineItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: str
    timestamp: datetime
    event_type: str
    actor: Optional[str] = None
    summary: str


class IncidentNoteItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: str
    author: Optional[str] = None
    content: str
    created_at: datetime


class IncidentEvidenceItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: str
    evidence_type: str
    reference_id: str
    summary: str
    added_by: Optional[str] = None
    created_at: datetime


class IncidentItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: str
    title: str
    description: str
    category: str
    severity: str
    status: Literal["Open", "Investigating", "Contained", "Resolved", "Closed"]
    source_type: str
    source_ref: Optional[str] = None
    assigned_to: Optional[str] = None
    resolution_summary: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class IncidentDetailResponse(IncidentItem):
    notes: list[IncidentNoteItem] = Field(default_factory=list)
    evidence: list[IncidentEvidenceItem] = Field(default_factory=list)
    timeline: list[IncidentTimelineItem] = Field(default_factory=list)


class PaginatedIncidentsResponse(BaseModel):
    items: list[IncidentItem]
    total: int
    page: int
    per_page: int
    total_pages: int


class IncidentStatisticsResponse(BaseModel):
    total_incidents: int
    open_count: int
    severity_counts: dict[str, int]
    category_counts: dict[str, int]
    status_counts: dict[str, int]
    trends: list[dict]


class IncidentExplainPayload(BaseModel):
    """Structured Gemini incident explanation (advisory only)."""

    incident_meaning: str
    observed_facts_summary: list[str]
    potential_impact: str
    recommended_response_steps: list[str]
    ai_disclaimer: str


class IncidentExplainResponse(BaseModel):
    incident_id: str
    model_used: str
    request_status: Literal["ok", "unconfigured", "timeout", "rate_limited", "invalid_response", "error"]
    observed_incident: IncidentItem
    explanation: Optional[IncidentExplainPayload] = None
    error: Optional[str] = None


class AIAnalyzeRequest(BaseModel):
    """Request schema for POST /api/ai/analyze."""

    inference_id: int = Field(..., ge=1)
    question: Optional[str] = Field(default=None, max_length=500)


class AIReportPayload(BaseModel):
    """Structured Gemini investigation report (validated JSON output)."""

    executive_summary: str
    observed_security_evidence: list[str]
    potential_risks: list[str]
    model_results_explanation: str
    anomaly_findings_explanation: str
    threat_intelligence_summary: str
    recommended_investigation_steps: list[str]
    recommended_defensive_actions: list[str]
    confidence_and_limitations: str
    ai_disclaimer: str


class AIAnalyzeResponse(BaseModel):
    """Response schema for POST /api/ai/analyze separating observed facts from AI interpretation."""

    investigation_id: Optional[int] = None
    inference_id: int
    session_id: str
    question: Optional[str] = None
    model_used: str
    request_status: Literal["ok", "unconfigured", "timeout", "rate_limited", "invalid_response", "error"]
    observed_facts: dict
    report: Optional[AIReportPayload] = None
    error: Optional[str] = None
    created_at: datetime


class CsvRowSuccess(BaseModel):
    """Single successfully analyzed CSV row."""

    row_number: int
    result: PredictResponse
    input_summary: dict


class CsvRowError(BaseModel):
    """Single failed CSV row with validation or duplicate error."""

    row_number: int
    session_id: Optional[str] = None
    error_type: Literal["duplicate", "validation"] = "validation"
    error: str


class CsvPredictResponse(BaseModel):
    """Batch CSV prediction summary and per-row results."""

    filename: str
    total_rows: int
    successful_rows: int
    failed_rows: int
    duplicate_rows: int = 0
    invalid_rows: int = 0
    results: list[CsvRowSuccess]
    errors: list[CsvRowError]


# ── Step 5H: Vulnerability Assessment Schemas ─────────────────────────────


class AssetCreateRequest(BaseModel):
    """Register an authorized software/host asset for vulnerability assessment."""

    name: str = Field(..., min_length=2, max_length=128)
    software_name: str = Field(..., min_length=2, max_length=128)
    software_version: str = Field(..., min_length=1, max_length=64)
    asset_type: Literal["server", "workstation", "application", "container", "library"] = "application"
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    exposure: Literal["internal", "dmz", "public"] = "internal"
    is_authorized: bool = True


class AssetItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    asset_id: str
    name: str
    software_name: str
    software_version: str
    asset_type: str
    criticality: str
    exposure: str
    is_authorized: bool
    last_scanned_at: Optional[datetime] = None
    created_at: datetime


class VulnerabilityScanRequest(BaseModel):
    """Trigger an authorized vulnerability assessment scan."""

    asset_ids: Optional[list[str]] = None
    cve_id: Optional[str] = Field(default=None, max_length=32)


class VulnerabilityScanItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    scan_id: str
    scan_type: str
    target_summary: str
    status: str
    assets_scanned: int
    vulns_found: int
    error_message: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None


class NVDCveItem(BaseModel):
    """Normalized NIST NVD CVE record."""

    cve_id: str
    description: str
    affected_version_range: Optional[str] = None
    cvss_score: Optional[float] = None
    severity: Literal["Critical", "High", "Medium", "Low", "None", "Unknown"]
    attack_vector: Optional[str] = None
    attack_complexity: Optional[str] = None
    privileges_required: Optional[str] = None
    user_interaction: Optional[str] = None
    confidentiality_impact: Optional[str] = None
    integrity_impact: Optional[str] = None
    availability_impact: Optional[str] = None
    exploit_available: bool = False
    references: list[str] = Field(default_factory=list)
    published_at: Optional[str] = None


class NVDSearchResponse(BaseModel):
    query: str
    source: Literal["nvd_live", "nvd_cache", "unavailable", "rate_limited", "timeout", "error"]
    total_results: int
    items: list[NVDCveItem] = Field(default_factory=list)
    error: Optional[str] = None


class VulnerabilityNoteRequest(BaseModel):
    author: Optional[str] = Field(default=None, max_length=64)
    content: str = Field(..., min_length=2, max_length=2000)


class VulnerabilityNoteItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    vuln_id: str
    author: Optional[str] = None
    content: str
    created_at: datetime


class VulnerabilityHistoryItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    vuln_id: str
    timestamp: datetime
    event_type: str
    actor: Optional[str] = None
    summary: str


class VulnerabilityUpdateRequest(BaseModel):
    status: Optional[Literal["Open", "In Progress", "Mitigated", "Resolved", "Accepted Risk"]] = None
    assigned_to: Optional[str] = Field(default=None, max_length=64)
    recommended_fix: Optional[str] = Field(default=None, max_length=2000)
    upgrade_recommendation: Optional[str] = Field(default=None, max_length=256)
    actor: Optional[str] = Field(default=None, max_length=64)


class VulnerabilityItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    vuln_id: str
    scan_id: str
    asset_id: Optional[str] = None
    asset_name: str
    software_name: str
    software_version: str
    cve_id: str
    description: str
    affected_version_range: Optional[str] = None
    cvss_score: Optional[float] = None
    severity: str
    attack_vector: Optional[str] = None
    attack_complexity: Optional[str] = None
    privileges_required: Optional[str] = None
    user_interaction: Optional[str] = None
    confidentiality_impact: Optional[str] = None
    integrity_impact: Optional[str] = None
    availability_impact: Optional[str] = None
    exploit_available: bool
    remediation_available: bool
    priority_score: float
    priority_explanation: str
    recommended_fix: str
    upgrade_recommendation: Optional[str] = None
    references: list[str] = Field(default_factory=list)
    published_at: Optional[str] = None
    status: Literal["Open", "In Progress", "Mitigated", "Resolved", "Accepted Risk"]
    assigned_to: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class VulnerabilityDetailResponse(VulnerabilityItem):
    notes: list[VulnerabilityNoteItem] = Field(default_factory=list)
    history: list[VulnerabilityHistoryItem] = Field(default_factory=list)


class PaginatedVulnerabilitiesResponse(BaseModel):
    items: list[VulnerabilityItem]
    total: int
    page: int
    per_page: int
    total_pages: int


class VulnerabilityStatisticsResponse(BaseModel):
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    none_unknown_count: int
    open_count: int
    resolved_count: int
    severity_counts: dict[str, int]
    status_counts: dict[str, int]
    top_affected_assets: list[dict]


class VulnerabilityExplainPayload(BaseModel):
    """Structured Gemini remediation explanation (advisory only)."""

    vulnerability_summary: str
    risk_context: str
    remediation_steps: list[str]
    upgrade_guidance: str
    verification_steps: list[str]
    ai_disclaimer: str


class VulnerabilityExplainResponse(BaseModel):
    vuln_id: str
    cve_id: str
    model_used: str
    request_status: Literal["ok", "unconfigured", "timeout", "rate_limited", "invalid_response", "error"]
    observed_vulnerability: VulnerabilityItem
    explanation: Optional[VulnerabilityExplainPayload] = None
    error: Optional[str] = None


# ── Step 5I: Security Posture & Risk Management Schemas ───────────────────


class SecurityScoreBreakdown(BaseModel):
    security_score: float
    score_category: Literal["Excellent", "Good", "Moderate", "Poor", "Critical"]
    formula_explanation: str
    deductions: list[dict]
    unavailable_modules: list[str]
    coverage_note: str


class UnifiedRiskItem(BaseModel):
    risk_id: str
    title: str
    source_module: str
    source_ref: str
    affected_asset: str
    severity: Literal["Critical", "High", "Medium", "Low"]
    risk_score: float
    priority_level: Literal["P1 - Immediate", "P2 - High", "P3 - Medium", "P4 - Low"]
    priority_reason: str
    potential_impact: str
    description: str
    detected_at: datetime
    status: str
    is_open: bool
    recommended_action: str


class PaginatedRisksResponse(BaseModel):
    items: list[UnifiedRiskItem]
    total: int
    page: int
    per_page: int
    total_pages: int


class AssetPostureItem(BaseModel):
    asset_id: str
    asset_name: str
    asset_type: str
    software_name: str
    software_version: str
    criticality: str
    exposure: str
    vulnerability_count: int
    open_vulnerability_count: int
    incident_count: int
    risk_level: Literal["Critical", "High", "Medium", "Low"]
    security_score: float
    coverage_status: str
    last_scanned_at: Optional[datetime] = None


class SecurityRecommendationItem(BaseModel):
    rec_id: str
    priority: Literal["Critical", "High", "Medium", "Low"]
    category: str
    title: str
    rationale: str
    recommended_action: str
    related_count: int


class PostureSnapshotItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    snapshot_id: str
    security_score: float
    score_category: str
    total_risks: int
    critical_risks: int
    high_risks: int
    medium_risks: int
    low_risks: int
    open_risks: int
    resolved_risks: int
    assets_attention: int
    created_at: datetime


class SecurityPostureOverviewResponse(BaseModel):
    score: SecurityScoreBreakdown
    total_risks: int
    critical_risks: int
    high_risks: int
    medium_risks: int
    low_risks: int
    open_issues: int
    resolved_issues: int
    assets_requiring_attention: int
    risk_distribution: dict[str, int]
    issues_by_module: dict[str, int]
    vulnerability_severity_dist: dict[str, int]
    incident_status_dist: dict[str, int]
    asset_risk_dist: dict[str, int]
    trends: list[dict]


class SecurityPostureExplainPayload(BaseModel):
    executive_summary: str
    posture_assessment: Optional[str] = None
    top_risks_explained: list[str]
    immediate_attention_areas: Optional[list[str]] = None
    remediation_priorities: list[str]
    management_summary: str
    risk_outlook: Optional[str] = None
    ai_disclaimer: str


class SecurityPostureExplainResponse(BaseModel):
    model_used: str
    request_status: Literal["ok", "unconfigured", "timeout", "rate_limited", "invalid_response", "error"]
    observed_score: float
    observed_category: str
    explanation: Optional[SecurityPostureExplainPayload] = None
    error: Optional[str] = None


# ── Step 5J: Security Operations & Alert Management Schemas ───────────────


class SecOpsAlertItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    alert_id: str
    source_module: str
    source_ref: str
    title: str
    description: str
    category: str
    severity: Literal["Critical", "High", "Medium", "Low"]
    risk_score: float
    priority_score: float
    priority_reason: str
    affected_asset: str
    related_ip: Optional[str] = None
    cve_id: Optional[str] = None
    detected_at: datetime
    status: Literal["New", "Acknowledged", "Investigating", "Escalated", "Resolved", "False Positive"]
    assigned_to: Optional[str] = None
    related_incident_id: Optional[str] = None
    resolution_notes: Optional[str] = None
    recommended_action: str
    created_at: datetime
    updated_at: datetime


class SecOpsAlertNoteItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: str
    author: Optional[str] = None
    content: str
    created_at: datetime


class SecOpsAlertHistoryItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: str
    timestamp: datetime
    event_type: str
    actor: Optional[str] = None
    summary: str


class SecOpsCorrelationItem(BaseModel):
    correlation_id: str
    indicator_type: str
    indicator_value: str
    reason: str
    confidence: Literal["high", "medium"]
    combined_severity: Literal["Critical", "High", "Medium", "Low"]
    alert_ids: list[str]
    recommended_investigation: str
    updated_at: datetime


class SecOpsAlertDetailResponse(SecOpsAlertItem):
    notes: list[SecOpsAlertNoteItem] = Field(default_factory=list)
    history: list[SecOpsAlertHistoryItem] = Field(default_factory=list)
    correlations: list[SecOpsCorrelationItem] = Field(default_factory=list)
    related_events: list[SecOpsAlertItem] = Field(default_factory=list)


class PaginatedSecOpsAlertsResponse(BaseModel):
    items: list[SecOpsAlertItem]
    total: int
    page: int
    per_page: int
    total_pages: int


class SecOpsOverviewResponse(BaseModel):
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
    unacknowledged_alerts: int
    investigating_alerts: int
    resolved_alerts: int
    severity_counts: dict[str, int]
    module_counts: dict[str, int]
    status_counts: dict[str, int]
    category_counts: dict[str, int]
    trends: list[dict]
    resolution_trends: list[dict]
    unread_notifications: int


class SecOpsAlertUpdateRequest(BaseModel):
    status: Optional[Literal["New", "Acknowledged", "Investigating", "Escalated", "Resolved", "False Positive"]] = None
    resolution_notes: Optional[str] = Field(default=None, max_length=2000)
    actor: Optional[str] = Field(default=None, max_length=64)


class SecOpsAlertNoteRequest(BaseModel):
    author: Optional[str] = Field(default=None, max_length=64)
    content: str = Field(..., min_length=2, max_length=2000)


class SecOpsAlertAssignRequest(BaseModel):
    assigned_to: str = Field(..., min_length=1, max_length=64)
    actor: Optional[str] = Field(default=None, max_length=64)


class SecOpsAlertEscalateRequest(BaseModel):
    actor: Optional[str] = Field(default=None, max_length=64)
    title: Optional[str] = Field(default=None, max_length=200)


class SecOpsLinkIncidentRequest(BaseModel):
    incident_id: str = Field(..., min_length=3, max_length=64)
    actor: Optional[str] = Field(default=None, max_length=64)


class SecOpsNotificationItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    notification_id: str
    alert_id: Optional[str] = None
    severity: str
    title: str
    message: str
    is_read: bool
    created_at: datetime


class SecOpsNotificationUpdateRequest(BaseModel):
    is_read: bool = True


class SecOpsWorkflowRuleItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    rule_id: str
    name: str
    trigger_type: str
    enabled: bool
    action_summary: str
    default_assignee: Optional[str] = None
    execution_count: int
    last_executed_at: Optional[datetime] = None


class SecOpsWorkflowUpdateRequest(BaseModel):
    rule_id: str = Field(..., min_length=2, max_length=64)
    enabled: Optional[bool] = None
    default_assignee: Optional[str] = Field(default=None, max_length=64)


class SecOpsExplainPayload(BaseModel):
    alert_summary: str
    suspicious_indicators: list[str]
    correlated_context: str
    potential_impact: str
    investigation_steps: list[str]
    incident_summary_draft: str
    ai_disclaimer: str


class SecOpsExplainResponse(BaseModel):
    alert_id: str
    model_used: str
    request_status: Literal["ok", "unconfigured", "timeout", "rate_limited", "invalid_response", "error"]
    observed_alert: SecOpsAlertItem
    explanation: Optional[SecOpsExplainPayload] = None
    error: Optional[str] = None


class UploadedDatasetSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    dataset_id: str
    name: str
    file_size_bytes: int
    row_count: int
    predicted_attacks: int
    avg_risk_score: float
    consensus_anomalies: int
    has_ground_truth: bool
    created_at: Optional[datetime] = None


class UploadedDatasetListResponse(BaseModel):
    datasets: list[UploadedDatasetSummary]


class UploadedDatasetUploadResponse(BaseModel):
    dataset: UploadedDatasetSummary
    warnings: list[str] = []

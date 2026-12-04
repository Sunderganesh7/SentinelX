"""
Security Posture & Risk Management Service (Step 5I).
Aggregates real telemetry and findings from Steps 5B-5H without double-counting,
computes a transparent 0-100 security score, prioritizes risks, evaluates asset posture,
stores historical snapshots, generates Gemini executive summaries, and exports PDF reports.
"""

import json
import uuid
from datetime import datetime, timezone

from fpdf import FPDF
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import (
    AssetInventory,
    IDSAlert,
    InferenceLog,
    NetworkMonitorEvent,
    SecurityIncident,
    SecurityPostureSnapshot,
    ThreatIntelCache,
    VulnerabilityFinding,
)
from backend.schemas import (
    AssetPostureItem,
    PostureSnapshotItem,
    SecurityPostureExplainPayload,
    SecurityPostureExplainResponse,
    SecurityPostureOverviewResponse,
    SecurityRecommendationItem,
    SecurityScoreBreakdown,
    UnifiedRiskItem,
)
from backend.services.ai_analyst_service import _run_gemini_structured

RESOLVED_VULN_STATUSES = {"Resolved", "Mitigated", "Accepted Risk"}
RESOLVED_INCIDENT_STATUSES = {"Resolved", "Closed"}
RESOLVED_IDS_STATUSES = {"Resolved", "False Positive"}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _norm_dt(dt: datetime | None) -> datetime:
    if dt is None:
        return _now_utc()
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _norm_sev(raw: str | None) -> str:
    val = (raw or "medium").strip().lower()
    if val in ("critical", "crit"):
        return "Critical"
    if val == "high":
        return "High"
    if val == "medium":
        return "Medium"
    return "Low"


def _classify_score(score: float) -> str:
    if score >= 90.0:
        return "Excellent"
    if score >= 75.0:
        return "Good"
    if score >= 60.0:
        return "Moderate"
    if score >= 40.0:
        return "Poor"
    return "Critical"


def _priority_from_score(score: float) -> str:
    if score >= 80.0:
        return "P1 - Immediate"
    if score >= 60.0:
        return "P2 - High"
    if score >= 35.0:
        return "P3 - Medium"
    return "P4 - Low"


def _latin1_safe(text: str | None) -> str:
    if not text:
        return ""
    return text.encode("latin-1", errors="replace").decode("latin-1")


def aggregate_risks(db: Session) -> tuple[list[UnifiedRiskItem], dict]:
    """
    Aggregate unified risks across Steps 5C-5H while avoiding double-counting
    IDS alerts or ML inferences already escalated into SecurityIncidents.
    """
    vulns = db.scalars(select(VulnerabilityFinding)).all()
    incidents = db.scalars(select(SecurityIncident)).all()
    ids_alerts = db.scalars(select(IDSAlert)).all()
    net_events = db.scalars(select(NetworkMonitorEvent)).all()
    ml_logs = db.scalars(
        select(InferenceLog).where(
            (InferenceLog.risk_tier.in_(["High", "Critical"])) | (InferenceLog.consensus_anomaly.is_(True))
        ).order_by(InferenceLog.created_at.desc()).limit(100)
    ).all()
    malicious_ti = db.scalars(
        select(ThreatIntelCache).where(ThreatIntelCache.verdict == "malicious")
    ).all()
    assets = db.scalars(select(AssetInventory)).all()
    asset_map = {a.asset_id: a for a in assets}

    escalated_ids = {i.source_ref for i in incidents if i.source_type == "ids_alert" and i.source_ref}
    escalated_ml = {i.source_ref for i in incidents if i.source_type == "ml_inference" and i.source_ref}

    risks: list[UnifiedRiskItem] = []

    # 1. Step 5H Vulnerability Findings
    for v in vulns:
        sev = _norm_sev(v.severity)
        is_open = v.status not in RESOLVED_VULN_STATUSES
        asset = asset_map.get(v.asset_id) if v.asset_id else None
        crit = asset.criticality if asset else "medium"
        exp = asset.exposure if asset else "internal"
        risk_score = float(v.priority_score)
        prio_reason = v.priority_explanation
        if not is_open:
            risk_score = round(risk_score * 0.2, 1)
            prio_reason = f"Status={v.status} (reduced residual weight); {prio_reason}"
        risks.append(
            UnifiedRiskItem(
                risk_id=f"RISK-{v.vuln_id}",
                title=f"{v.cve_id} on {v.software_name} {v.software_version}",
                source_module="Vulnerability Assessment (5H)",
                source_ref=v.vuln_id,
                affected_asset=v.asset_name,
                severity=sev,
                risk_score=risk_score,
                priority_level=_priority_from_score(risk_score),
                priority_reason=prio_reason,
                potential_impact=f"Asset criticality={crit}, exposure={exp}. {v.description[:180]}",
                description=v.description,
                detected_at=_norm_dt(v.created_at),
                status=v.status,
                is_open=is_open,
                recommended_action=v.upgrade_recommendation or v.recommended_fix,
            )
        )

    # 2. Step 5G Security Incidents
    for inc in incidents:
        sev = _norm_sev(inc.severity)
        is_open = inc.status not in RESOLVED_INCIDENT_STATUSES
        base_map = {"Critical": 92.0, "High": 74.0, "Medium": 48.0, "Low": 22.0}
        r_score = base_map[sev] if is_open else round(base_map[sev] * 0.15, 1)
        risks.append(
            UnifiedRiskItem(
                risk_id=f"RISK-{inc.incident_id}",
                title=inc.title,
                source_module="Incident Response (5G)",
                source_ref=inc.incident_id,
                affected_asset=inc.source_ref or "SOC Case",
                severity=sev,
                risk_score=r_score,
                priority_level=_priority_from_score(r_score),
                priority_reason=f"Incident severity={sev}, status={inc.status}, source={inc.source_type}",
                potential_impact=f"Active security incident ({inc.category}) requiring SOC containment/triage.",
                description=inc.description,
                detected_at=_norm_dt(inc.created_at),
                status=inc.status,
                is_open=is_open,
                recommended_action=inc.resolution_summary or f"Investigate and progress {inc.incident_id} to containment.",
            )
        )

    # 3. Step 5F IDS Alerts (excluding already-escalated incidents)
    for a in ids_alerts:
        if a.alert_id in escalated_ids:
            continue
        sev = _norm_sev(a.severity)
        is_open = a.status not in RESOLVED_IDS_STATUSES
        base_map = {"Critical": 86.0, "High": 68.0, "Medium": 42.0, "Low": 18.0}
        r_score = base_map[sev] if is_open else round(base_map[sev] * 0.1, 1)
        target_host = a.dst_ip or a.src_ip or "Monitored Host"
        risks.append(
            UnifiedRiskItem(
                risk_id=f"RISK-{a.alert_id}",
                title=f"IDS {a.rule_name} ({a.category})",
                source_module="Intrusion Detection (5F)",
                source_ref=a.alert_id,
                affected_asset=target_host,
                severity=sev,
                risk_score=r_score,
                priority_level=_priority_from_score(r_score),
                priority_reason=f"IDS confidence={a.confidence}, status={a.status}, rule={a.rule_name}",
                potential_impact=f"Potential {a.category} activity targeting {target_host}.",
                description=a.evidence,
                detected_at=_norm_dt(a.timestamp),
                status=a.status,
                is_open=is_open,
                recommended_action=a.recommended_action,
            )
        )

    # 4. Step 5E/5F Network Monitoring Suspicious Indicators
    for n in net_events[:100]:
        sev = _norm_sev(n.severity)
        base_map = {"Critical": 80.0, "High": 62.0, "Medium": 38.0, "Low": 16.0}
        r_score = base_map[sev]
        risks.append(
            UnifiedRiskItem(
                risk_id=f"RISK-{n.event_id}",
                title=f"Network Indicator: {n.rule_name} ({n.protocol})",
                source_module="Network Monitoring (5E)",
                source_ref=n.event_id,
                affected_asset=n.dst_ip or n.interface,
                severity=sev,
                risk_score=r_score,
                priority_level=_priority_from_score(r_score),
                priority_reason=f"Passive indicator on {n.interface} ({n.direction} {n.protocol})",
                potential_impact="Suspicious network behavior indicator; requires analyst corroboration.",
                description=n.reason,
                detected_at=_norm_dt(n.timestamp),
                status="Observed",
                is_open=True,
                recommended_action=f"Inspect traffic between {n.src_ip or 'local'} and {n.dst_ip or 'remote'} on {n.interface}.",
            )
        )

    # 5. Step 5C High/Critical ML Detections (excluding escalated incidents)
    for m in ml_logs:
        ref = f"INF_{m.id}"
        if ref in escalated_ml:
            continue
        sev = "Critical" if m.risk_tier == "Critical" else ("High" if m.risk_tier == "High" else "Medium")
        r_score = round(min(100.0, max(20.0, float(m.risk_score))), 1)
        risks.append(
            UnifiedRiskItem(
                risk_id=f"RISK-{ref}",
                title=f"ML Detection: {m.risk_tier} risk session {m.session_id}",
                source_module="ML Threat Detection (5C)",
                source_ref=ref,
                affected_asset=m.session_id,
                severity=sev,
                risk_score=r_score,
                priority_level=_priority_from_score(r_score),
                priority_reason=f"ML risk_score={m.risk_score:.1f}, best_prob={m.best_probability:.2f}, consensus_anomaly={m.consensus_anomaly}",
                potential_impact="High-risk or anomalous session behavior flagged by ML ensemble.",
                description=f"Session {m.session_id} classified by {m.best_model} (risk_tier={m.risk_tier}).",
                detected_at=_norm_dt(m.created_at),
                status="Open",
                is_open=True,
                recommended_action="Inspect session telemetry in Session Inspector or escalate to Incident Response.",
            )
        )

    # 6. Step 5E Threat Intelligence Malicious IOCs
    for ti in malicious_ti:
        risks.append(
            UnifiedRiskItem(
                risk_id=f"RISK-TI-{ti.id}",
                title=f"Malicious IOC ({ti.indicator_type}): {ti.indicator}",
                source_module="Threat Intelligence (5E)",
                source_ref=ti.indicator,
                affected_asset=ti.indicator,
                severity="High",
                risk_score=72.0,
                priority_level="P2 - High",
                priority_reason=f"Provider {ti.provider} reported malicious verdict",
                potential_impact=f"Confirmed malicious reputation for {ti.indicator} via {ti.provider}.",
                description=f"Indicator {ti.indicator} ({ti.indicator_type}) flagged malicious by {ti.provider}.",
                detected_at=_norm_dt(ti.lookup_timestamp),
                status="Open",
                is_open=True,
                recommended_action=f"Check logs/sessions for connections involving {ti.indicator}.",
            )
        )

    risks.sort(key=lambda r: (r.is_open, r.risk_score, r.detected_at), reverse=True)

    meta = {
        "vulns": vulns,
        "incidents": incidents,
        "ids_alerts": ids_alerts,
        "net_events": net_events,
        "ml_logs": ml_logs,
        "malicious_ti": malicious_ti,
        "assets": assets,
    }
    return risks, meta


def compute_asset_posture(db: Session) -> list[AssetPostureItem]:
    """Compute asset-level security score and risk level from Step 5H inventory + findings."""
    assets = db.scalars(select(AssetInventory).order_by(AssetInventory.created_at.desc())).all()
    vulns = db.scalars(select(VulnerabilityFinding)).all()
    incidents = db.scalars(select(SecurityIncident)).all()

    result: list[AssetPostureItem] = []
    for a in assets:
        a_vulns = [
            v for v in vulns
            if v.asset_id == a.asset_id or (v.software_name == a.software_name and v.software_version == a.software_version)
        ]
        open_vulns = [v for v in a_vulns if v.status not in RESOLVED_VULN_STATUSES]
        a_incidents = [
            i for i in incidents
            if i.status not in RESOLVED_INCIDENT_STATUSES
            and (a.name.lower() in i.title.lower() or a.software_name.lower() in i.description.lower())
        ]

        deduction = 0.0
        for v in open_vulns:
            if v.severity == "Critical":
                deduction += 25.0
            elif v.severity == "High":
                deduction += 15.0
            elif v.severity == "Medium":
                deduction += 7.0
            else:
                deduction += 2.0
        deduction += len(a_incidents) * 15.0
        if a.exposure in ("public", "dmz") and open_vulns:
            deduction += 8.0

        score = round(max(0.0, min(100.0, 100.0 - deduction)), 1)
        if score < 40.0 or any(v.severity == "Critical" for v in open_vulns):
            risk_level = "Critical"
        elif score < 65.0 or any(v.severity == "High" for v in open_vulns):
            risk_level = "High"
        elif score < 85.0 or open_vulns:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        coverage = (
            "Assessed via NVD scan (no host agent)"
            if a.last_scanned_at
            else "Registered only (not yet scanned)"
        )
        result.append(
            AssetPostureItem(
                asset_id=a.asset_id,
                asset_name=a.name,
                asset_type=a.asset_type,
                software_name=a.software_name,
                software_version=a.software_version,
                criticality=a.criticality,
                exposure=a.exposure,
                vulnerability_count=len(a_vulns),
                open_vulnerability_count=len(open_vulns),
                incident_count=len(a_incidents),
                risk_level=risk_level,
                security_score=score,
                coverage_status=coverage,
                last_scanned_at=a.last_scanned_at,
            )
        )
    return result


def compute_security_score(risks: list[UnifiedRiskItem], asset_posture: list[AssetPostureItem], meta: dict) -> SecurityScoreBreakdown:
    """Transparently compute 0-100 security posture score from active unresolved risks."""
    active = [r for r in risks if r.is_open]
    crit_open = sum(1 for r in active if r.severity == "Critical")
    high_open = sum(1 for r in active if r.severity == "High")
    med_open = sum(1 for r in active if r.severity == "Medium")
    low_open = sum(1 for r in active if r.severity == "Low")
    exposed_vuln_assets = sum(
        1 for a in asset_posture if a.exposure in ("public", "dmz") and a.open_vulnerability_count > 0
    )

    crit_ded = min(45.0, crit_open * 12.0)
    high_ded = min(25.0, high_open * 6.0)
    med_ded = min(15.0, med_open * 2.5)
    low_ded = min(5.0, low_open * 0.75)
    exp_ded = min(10.0, exposed_vuln_assets * 3.0)

    total_ded = crit_ded + high_ded + med_ded + low_ded + exp_ded
    score = round(max(0.0, min(100.0, 100.0 - total_ded)), 1)
    category = _classify_score(score)

    unavailable: list[str] = []
    if not meta["assets"]:
        unavailable.append("Asset Inventory (5H): no assets registered")
    if not meta["vulns"]:
        unavailable.append("Vulnerability Assessment (5H): no vulnerability scans recorded")
    if not meta["incidents"]:
        unavailable.append("Incident Response (5G): no incidents recorded")
    if not meta["ids_alerts"]:
        unavailable.append("Intrusion Detection (5F): no IDS alerts recorded")
    if not meta["net_events"]:
        unavailable.append("Network Monitoring (5E): no network events recorded")

    deductions = [
        {"factor": "Active Critical Risks", "count": crit_open, "points_deducted": crit_ded, "cap": 45.0},
        {"factor": "Active High Risks", "count": high_open, "points_deducted": high_ded, "cap": 25.0},
        {"factor": "Active Medium Risks", "count": med_open, "points_deducted": med_ded, "cap": 15.0},
        {"factor": "Active Low Risks", "count": low_open, "points_deducted": low_ded, "cap": 5.0},
        {"factor": "Exposed Vulnerable Assets (Public/DMZ)", "count": exposed_vuln_assets, "points_deducted": exp_ded, "cap": 10.0},
    ]
    coverage_note = (
        f"{len(unavailable)} module(s) have no telemetry yet; missing data is reported rather than assumed risk-free."
        if unavailable
        else "All cybersecurity modules have active telemetry."
    )
    formula = (
        "Score = clamp(100 - [min(45, 12*CriticalOpen) + min(25, 6*HighOpen) + "
        "min(15, 2.5*MediumOpen) + min(5, 0.75*LowOpen) + min(10, 3*ExposedVulnerableAssets)], 0, 100). "
        "Resolved/Closed/Mitigated items are excluded from active deductions, and escalated IDS/ML findings are deduplicated."
    )
    return SecurityScoreBreakdown(
        security_score=score,
        score_category=category,
        formula_explanation=formula,
        deductions=deductions,
        unavailable_modules=unavailable,
        coverage_note=coverage_note,
    )


def generate_recommendations(
    risks: list[UnifiedRiskItem],
    asset_posture: list[AssetPostureItem],
) -> list[SecurityRecommendationItem]:
    """Generate actionable recommendations strictly grounded in observed open risks."""
    recs: list[SecurityRecommendationItem] = []
    open_vulns = [r for r in risks if r.is_open and "Vulnerability" in r.source_module]
    crit_high_vulns = [r for r in open_vulns if r.severity in ("Critical", "High")]
    open_incidents = [r for r in risks if r.is_open and "Incident" in r.source_module]
    open_ids = [r for r in risks if r.is_open and "Intrusion Detection" in r.source_module]
    net_ml = [r for r in risks if r.is_open and ("Network Monitoring" in r.source_module or "ML Threat" in r.source_module)]
    exposed_assets = [a for a in asset_posture if a.exposure in ("public", "dmz") and a.open_vulnerability_count > 0]

    if crit_high_vulns:
        recs.append(
            SecurityRecommendationItem(
                rec_id="REC-PATCH-CRIT",
                priority="Critical",
                category="Vulnerability Management",
                title="Patch or upgrade software with Critical/High CVEs",
                rationale=f"{len(crit_high_vulns)} unresolved Critical/High vulnerabilities detected.",
                recommended_action="Prioritize P1/P2 findings in Vulnerability Assessment and deploy vendor patches.",
                related_count=len(crit_high_vulns),
            )
        )
    if open_incidents:
        recs.append(
            SecurityRecommendationItem(
                rec_id="REC-INC-TRIAGE",
                priority="High",
                category="Incident Response",
                title="Review and contain open security incidents",
                rationale=f"{len(open_incidents)} open or active incidents await containment/resolution.",
                recommended_action="Assign analysts in Incident Response and document containment steps.",
                related_count=len(open_incidents),
            )
        )
    if exposed_assets:
        recs.append(
            SecurityRecommendationItem(
                rec_id="REC-ASSET-HARDEN",
                priority="High",
                category="Asset Exposure",
                title="Harden internet/DMZ-exposed assets with open vulnerabilities",
                rationale=f"{len(exposed_assets)} public/DMZ asset(s) have unresolved vulnerabilities.",
                recommended_action="Restrict network exposure, enforce WAF/firewall rules, and patch affected packages.",
                related_count=len(exposed_assets),
            )
        )
    if open_ids:
        recs.append(
            SecurityRecommendationItem(
                rec_id="REC-IDS-INVESTIGATE",
                priority="Medium",
                category="Intrusion Detection",
                title="Investigate unacknowledged IDS alerts",
                rationale=f"{len(open_ids)} IDS alert(s) have not yet been resolved or escalated.",
                recommended_action="Triage alerts in Intrusion Detection and escalate confirmed threats to Incidents.",
                related_count=len(open_ids),
            )
        )
    if net_ml:
        recs.append(
            SecurityRecommendationItem(
                rec_id="REC-NET-ML",
                priority="Medium",
                category="Network & ML Telemetry",
                title="Review suspicious network indicators and high-risk ML sessions",
                rationale=f"{len(net_ml)} suspicious network/ML indicator(s) observed.",
                recommended_action="Correlate session IPs with Threat Intelligence and verify host legitimacy.",
                related_count=len(net_ml),
            )
        )
    return recs


def build_overview(db: Session) -> SecurityPostureOverviewResponse:
    risks, meta = aggregate_risks(db)
    asset_posture = compute_asset_posture(db)
    score = compute_security_score(risks, asset_posture, meta)

    risk_dist = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    by_module: dict[str, int] = {}
    for r in risks:
        risk_dist[r.severity] = risk_dist.get(r.severity, 0) + 1
        by_module[r.source_module] = by_module.get(r.source_module, 0) + 1

    vuln_sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for v in meta["vulns"]:
        s = _norm_sev(v.severity)
        vuln_sev[s] = vuln_sev.get(s, 0) + 1

    inc_status = {"Open": 0, "Investigating": 0, "Contained": 0, "Resolved": 0, "Closed": 0}
    for inc in meta["incidents"]:
        inc_status[inc.status] = inc_status.get(inc.status, 0) + 1

    asset_dist = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for a in asset_posture:
        asset_dist[a.risk_level] = asset_dist.get(a.risk_level, 0) + 1

    open_issues = sum(1 for r in risks if r.is_open)
    resolved_issues = len(risks) - open_issues
    assets_attention = sum(1 for a in asset_posture if a.risk_level in ("Critical", "High") or a.open_vulnerability_count > 0)

    snapshots = db.scalars(
        select(SecurityPostureSnapshot).order_by(SecurityPostureSnapshot.created_at.asc()).limit(30)
    ).all()
    trends = [
        {
            "timestamp": s.created_at.strftime("%Y-%m-%d %H:%M"),
            "security_score": s.security_score,
            "critical_high": s.critical_risks + s.high_risks,
            "open_risks": s.open_risks,
            "resolved_risks": s.resolved_risks,
        }
        for s in snapshots
    ]

    return SecurityPostureOverviewResponse(
        score=score,
        total_risks=len(risks),
        critical_risks=risk_dist["Critical"],
        high_risks=risk_dist["High"],
        medium_risks=risk_dist["Medium"],
        low_risks=risk_dist["Low"],
        open_issues=open_issues,
        resolved_issues=resolved_issues,
        assets_requiring_attention=assets_attention,
        risk_distribution=risk_dist,
        issues_by_module=by_module,
        vulnerability_severity_dist=vuln_sev,
        incident_status_dist=inc_status,
        asset_risk_dist=asset_dist,
        trends=trends,
    )


def create_posture_snapshot(db: Session) -> PostureSnapshotItem:
    overview = build_overview(db)
    snap = SecurityPostureSnapshot(
        snapshot_id=f"POSTURE_{uuid.uuid4().hex[:10].upper()}",
        security_score=overview.score.security_score,
        score_category=overview.score.score_category,
        total_risks=overview.total_risks,
        critical_risks=overview.critical_risks,
        high_risks=overview.high_risks,
        medium_risks=overview.medium_risks,
        low_risks=overview.low_risks,
        open_risks=overview.open_issues,
        resolved_risks=overview.resolved_issues,
        assets_attention=overview.assets_requiring_attention,
        risk_distribution_json=json.dumps(overview.risk_distribution),
        asset_summary_json=json.dumps(overview.asset_risk_dist),
        unavailable_modules_json=json.dumps(overview.score.unavailable_modules),
    )
    db.add(snap)
    db.commit()
    db.refresh(snap)
    return PostureSnapshotItem.model_validate(snap)


async def explain_security_posture(db: Session) -> SecurityPostureExplainResponse:
    overview = build_overview(db)
    risks, _ = aggregate_risks(db)
    asset_posture = compute_asset_posture(db)
    recs = generate_recommendations(risks, asset_posture)

    context = {
        "security_score": overview.score.security_score,
        "score_category": overview.score.score_category,
        "coverage_note": overview.score.coverage_note,
        "total_risks": overview.total_risks,
        "critical_risks": overview.critical_risks,
        "high_risks": overview.high_risks,
        "medium_risks": overview.medium_risks,
        "low_risks": overview.low_risks,
        "open_issues": overview.open_issues,
        "resolved_issues": overview.resolved_issues,
        "assets_requiring_attention": overview.assets_requiring_attention,
        "risk_distribution": overview.risk_distribution,
        "asset_risk_dist": overview.asset_risk_dist,
        "unavailable_modules": overview.score.unavailable_modules,
        "top_open_risks": [r.model_dump(mode="json") for r in risks if r.is_open][:8],
        "asset_posture": [a.model_dump(mode="json") for a in asset_posture[:10]],
        "recommendations": [rc.model_dump() for rc in recs],
    }
    prompt = (
        "Summarize the organization's security posture using ONLY the observed data in <posture_json>.\n"
        "Clearly distinguish unavailable/empty modules from zero values, and distinguish verified findings from AI advisory recommendations.\n"
        "Do not invent risks, scores, assets, or modify statuses.\n"
        "Populate all fields: executive_summary (Executive Security Summary), posture_assessment (Current Security Posture Assessment), "
        "top_risks_explained (Most Important Risks), immediate_attention_areas (Areas Requiring Immediate Attention), "
        "remediation_priorities (Recommended Remediation Actions), management_summary, risk_outlook (Overall Risk Outlook), and ai_disclaimer.\n\n"
        f"<posture_json>\n{json.dumps(context, indent=2, default=str)}\n</posture_json>\n"
    )
    parsed, model_name, status, err = await _run_gemini_structured(prompt, SecurityPostureExplainPayload)
    return SecurityPostureExplainResponse(
        model_used=model_name,
        request_status=status,
        observed_score=overview.score.security_score,
        observed_category=overview.score.score_category,
        explanation=parsed,
        error=err,
    )


def generate_posture_pdf_report(db: Session) -> bytes:
    from backend.services.pdf_report_service import generate_posture_enterprise_pdf

    pdf_bytes, _ = generate_posture_enterprise_pdf(db)
    return pdf_bytes

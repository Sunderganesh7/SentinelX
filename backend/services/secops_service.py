"""
Automated Security Operations & Alert Management Service (Step 5J).
Collects alerts from Steps 5C-5I with strict source deduplication, correlates related
events by shared indicators, computes transparent priority scores, runs safe automated
workflows, manages analyst notifications, integrates Gemini AI, and exports PDF reports.
"""

import json
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from fpdf import FPDF
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import (
    AssetInventory,
    IDSAlert,
    InferenceLog,
    NetworkMonitorEvent,
    SecOpsAlert,
    SecOpsAlertHistory,
    SecOpsAlertNote,
    SecOpsCorrelation,
    SecOpsNotification,
    SecOpsWorkflowRule,
    SecurityIncident,
    SecurityPostureSnapshot,
    ThreatIntelCache,
    VulnerabilityFinding,
)
from backend.schemas import (
    IncidentCreateRequest,
    SecOpsAlertAssignRequest,
    SecOpsAlertDetailResponse,
    SecOpsAlertEscalateRequest,
    SecOpsAlertHistoryItem,
    SecOpsAlertItem,
    SecOpsAlertNoteItem,
    SecOpsAlertNoteRequest,
    SecOpsAlertUpdateRequest,
    SecOpsCorrelationItem,
    SecOpsExplainPayload,
    SecOpsExplainResponse,
    SecOpsLinkIncidentRequest,
    SecOpsOverviewResponse,
)
from backend.services import incident_service
from backend.services.ai_analyst_service import _run_gemini_structured

SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
_SYNC_LOCK = threading.Lock()
_LAST_SYNC_TS = 0.0
_SYNC_COOLDOWN_SECONDS = 2.0

DEFAULT_WORKFLOWS = [
    {
        "rule_id": "WF_CRIT_ESCALATE",
        "name": "Critical Alert Auto-Incident & Notify",
        "trigger_type": "critical_alert",
        "enabled": True,
        "action_summary": "Create/link security incident, notify analyst, and mark for immediate investigation (no blocking).",
    },
    {
        "rule_id": "WF_HIGH_VULN",
        "name": "High-Risk Vulnerability Triage",
        "trigger_type": "high_vuln",
        "enabled": True,
        "action_summary": "Notify analyst and prioritize remediation tracking for Critical/High CVEs.",
    },
    {
        "rule_id": "WF_NET_CORRELATE",
        "name": "Repeated Network Indicator Correlation",
        "trigger_type": "repeated_network",
        "enabled": True,
        "action_summary": "Correlate repeated suspicious network events and generate investigation recommendation.",
    },
]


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


def _latin1_safe(text: str | None) -> str:
    if not text:
        return ""
    return text.encode("latin-1", errors="replace").decode("latin-1")


def init_secops_workflows(db: Session) -> None:
    """Seed default safe automated workflow rules idempotently."""
    for wf in DEFAULT_WORKFLOWS:
        existing = db.scalar(select(SecOpsWorkflowRule).where(SecOpsWorkflowRule.rule_id == wf["rule_id"]))
        if existing is None:
            db.add(SecOpsWorkflowRule(**wf))
    db.commit()


def compute_alert_priority(
    severity: str,
    risk_score: float,
    asset_criticality: str = "medium",
    ti_malicious: bool = False,
    exploit_verified: bool = False,
    correlated_count: int = 0,
    has_open_incident: bool = False,
) -> tuple[float, str]:
    """Compute transparent 0-100 alert priority score and rationale."""
    sev_base = {"Critical": 42.0, "High": 30.0, "Medium": 18.0, "Low": 8.0}.get(severity, 15.0)
    score = sev_base
    reasons = [f"Severity={severity} (+{sev_base:.0f})"]

    rs_pts = round(min(25.0, max(0.0, risk_score) * 0.25), 1)
    if rs_pts > 0:
        score += rs_pts
        reasons.append(f"RiskScore={risk_score:.1f} (+{rs_pts})")

    crit_pts = {"critical": 10.0, "high": 7.0, "medium": 3.0, "low": 0.0}.get(asset_criticality, 3.0)
    if crit_pts > 0:
        score += crit_pts
        reasons.append(f"AssetCriticality={asset_criticality} (+{crit_pts:.0f})")

    if ti_malicious:
        score += 10.0
        reasons.append("ThreatIntel=malicious (+10)")
    if exploit_verified:
        score += 8.0
        reasons.append("VerifiedExploit (+8)")
    if correlated_count > 1:
        c_pts = min(10.0, (correlated_count - 1) * 3.0)
        score += c_pts
        reasons.append(f"CorrelatedEvents={correlated_count} (+{c_pts:.0f})")
    if has_open_incident:
        score += 5.0
        reasons.append("LinkedOpenIncident (+5)")

    return round(min(100.0, score), 1), "; ".join(reasons)


def _add_history(db: Session, alert_id: str, event_type: str, summary: str, actor: str | None = None) -> None:
    db.add(SecOpsAlertHistory(alert_id=alert_id, event_type=event_type, actor=actor, summary=summary))


def _add_notification(db: Session, alert_id: str | None, severity: str, title: str, message: str) -> None:
    db.add(
        SecOpsNotification(
            notification_id=f"NOTIF_{uuid.uuid4().hex[:10].upper()}",
            alert_id=alert_id,
            severity=severity,
            title=title[:200],
            message=message,
            is_read=False,
        )
    )


def _create_alert_if_new(
    db: Session,
    existing_keys: set[tuple[str, str]],
    *,
    source_module: str,
    source_ref: str,
    title: str,
    description: str,
    category: str,
    severity: str,
    risk_score: float,
    affected_asset: str,
    related_ip: str | None,
    cve_id: str | None,
    detected_at: datetime,
    recommended_action: str,
    related_incident_id: str | None = None,
    asset_criticality: str = "medium",
    ti_malicious: bool = False,
    exploit_verified: bool = False,
) -> SecOpsAlert | None:
    key = (source_module, source_ref)
    if key in existing_keys:
        return None
    existing_keys.add(key)

    prio_score, prio_reason = compute_alert_priority(
        severity=severity,
        risk_score=risk_score,
        asset_criticality=asset_criticality,
        ti_malicious=ti_malicious,
        exploit_verified=exploit_verified,
        has_open_incident=bool(related_incident_id),
    )
    alert_id = f"SOP_{uuid.uuid4().hex[:10].upper()}"
    now = _now_utc()
    row = SecOpsAlert(
        alert_id=alert_id,
        source_module=source_module,
        source_ref=source_ref,
        title=title[:200],
        description=description,
        category=category,
        severity=severity,
        risk_score=risk_score,
        priority_score=prio_score,
        priority_reason=prio_reason,
        affected_asset=affected_asset[:128],
        related_ip=related_ip,
        cve_id=cve_id,
        detected_at=_norm_dt(detected_at),
        status="New",
        related_incident_id=related_incident_id,
        recommended_action=recommended_action,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    _add_history(db, alert_id, "collected", f"Collected from {source_module} ({source_ref})")
    if severity in ("Critical", "High"):
        _add_notification(
            db,
            alert_id,
            severity,
            f"{severity} Alert: {title[:120]}",
            f"Detected in {source_module} affecting {affected_asset}.",
        )
    return row


def _execute_safe_workflows(db: Session, new_alerts: list[SecOpsAlert]) -> None:
    """Execute enabled safe automated workflows on newly collected alerts."""
    if not new_alerts:
        return
    init_secops_workflows(db)
    rules = {r.trigger_type: r for r in db.scalars(select(SecOpsWorkflowRule)).all()}

    crit_rule = rules.get("critical_alert")
    if crit_rule and crit_rule.enabled:
        for alert in new_alerts:
            if alert.severity == "Critical" and not alert.related_incident_id:
                try:
                    inc = incident_service.create_incident(
                        db,
                        IncidentCreateRequest(
                            title=f"[Auto-SecOps] {alert.title}"[:200],
                            description=alert.description[:1900] if len(alert.description) >= 5 else "Critical SecOps alert.",
                            category="manual",
                            severity="critical",
                            assigned_to=crit_rule.default_assignee,
                        ),
                    )
                    alert.related_incident_id = inc.incident_id
                    alert.status = "Investigating"
                    if crit_rule.default_assignee and not alert.assigned_to:
                        alert.assigned_to = crit_rule.default_assignee
                    _add_history(
                        db,
                        alert.alert_id,
                        "workflow_executed",
                        f"Workflow '{crit_rule.name}' linked incident {inc.incident_id} & marked Investigating",
                        actor="SecOps-Automation",
                    )
                    crit_rule.execution_count += 1
                    crit_rule.last_executed_at = _now_utc()
                except Exception:
                    pass

    vuln_rule = rules.get("high_vuln")
    if vuln_rule and vuln_rule.enabled:
        for alert in new_alerts:
            if alert.source_module == "Vulnerability Assessment" and alert.severity in ("Critical", "High"):
                if vuln_rule.default_assignee and not alert.assigned_to:
                    alert.assigned_to = vuln_rule.default_assignee
                _add_history(
                    db,
                    alert.alert_id,
                    "workflow_executed",
                    f"Workflow '{vuln_rule.name}' flagged for remediation tracking",
                    actor="SecOps-Automation",
                )
                vuln_rule.execution_count += 1
                vuln_rule.last_executed_at = _now_utc()


def sync_and_collect_alerts(db: Session, force: bool = False) -> list[SecOpsAlert]:
    """Collect real findings across Steps 5C-5I with strict source deduplication."""
    global _LAST_SYNC_TS
    with _SYNC_LOCK:
        now_m = time.monotonic()
        if not force and (now_m - _LAST_SYNC_TS) < _SYNC_COOLDOWN_SECONDS:
            existing_rows = db.scalars(
                select(SecOpsAlert).order_by(SecOpsAlert.priority_score.desc(), SecOpsAlert.detected_at.desc())
            ).all()
            if existing_rows:
                return existing_rows
        res = _sync_and_collect_alerts_locked(db)
        _LAST_SYNC_TS = time.monotonic()
        return res


def _sync_and_collect_alerts_locked(db: Session) -> list[SecOpsAlert]:
    init_secops_workflows(db)
    existing = db.scalars(select(SecOpsAlert)).all()
    existing_keys = {(a.source_module, a.source_ref) for a in existing}

    malicious_ips = {
        ti.indicator
        for ti in db.scalars(
            select(ThreatIntelCache).where(ThreatIntelCache.verdict == "malicious")
        ).all()
    }
    asset_crit = {
        a.asset_id: a.criticality for a in db.scalars(select(AssetInventory)).all()
    }

    newly_created: list[SecOpsAlert] = []

    # 1. Step 5F IDS Alerts
    for a in db.scalars(select(IDSAlert)).all():
        ip = a.src_ip or a.dst_ip
        row = _create_alert_if_new(
            db,
            existing_keys,
            source_module="Intrusion Detection",
            source_ref=a.alert_id,
            title=f"IDS {a.rule_name} ({a.category})",
            description=a.evidence,
            category=a.category,
            severity=_norm_sev(a.severity),
            risk_score=85.0 if a.severity == "critical" else (70.0 if a.severity == "high" else 45.0),
            affected_asset=a.dst_ip or a.src_ip or "Monitored Host",
            related_ip=ip,
            cve_id=None,
            detected_at=a.timestamp,
            recommended_action=a.recommended_action,
            ti_malicious=bool(ip and ip in malicious_ips),
        )
        if row:
            newly_created.append(row)

    # 2. Step 5H Vulnerabilities
    for v in db.scalars(select(VulnerabilityFinding)).all():
        row = _create_alert_if_new(
            db,
            existing_keys,
            source_module="Vulnerability Assessment",
            source_ref=v.vuln_id,
            title=f"{v.cve_id} on {v.software_name} {v.software_version}",
            description=v.description,
            category="vulnerability",
            severity=_norm_sev(v.severity),
            risk_score=v.priority_score,
            affected_asset=v.asset_name,
            related_ip=None,
            cve_id=v.cve_id,
            detected_at=v.created_at,
            recommended_action=v.upgrade_recommendation or v.recommended_fix,
            asset_criticality=asset_crit.get(v.asset_id, "medium") if v.asset_id else "medium",
            exploit_verified=v.exploit_available,
        )
        if row:
            newly_created.append(row)

    # 3. Step 5G Security Incidents (skip incidents already linked to a SecOpsAlert to avoid feedback loop)
    linked_incidents = {a.related_incident_id for a in existing if a.related_incident_id}
    for inc in db.scalars(select(SecurityIncident)).all():
        if inc.incident_id in linked_incidents or inc.title.startswith("[Auto-SecOps]"):
            continue
        row = _create_alert_if_new(
            db,
            existing_keys,
            source_module="Incident Response",
            source_ref=inc.incident_id,
            title=inc.title,
            description=inc.description,
            category=inc.category,
            severity=_norm_sev(inc.severity),
            risk_score=90.0 if inc.severity == "critical" else (72.0 if inc.severity == "high" else 50.0),
            affected_asset=inc.source_ref or "SOC Case",
            related_ip=None,
            cve_id=None,
            detected_at=inc.created_at,
            recommended_action=inc.resolution_summary or f"Investigate incident {inc.incident_id}.",
            related_incident_id=inc.incident_id,
        )
        if row:
            newly_created.append(row)

    # 4. Step 5E/5F Network Monitoring
    for n in db.scalars(select(NetworkMonitorEvent).order_by(NetworkMonitorEvent.timestamp.desc()).limit(100)).all():
        ip = n.src_ip or n.dst_ip
        row = _create_alert_if_new(
            db,
            existing_keys,
            source_module="Network Monitoring",
            source_ref=n.event_id,
            title=f"Network Indicator: {n.rule_name} ({n.protocol})",
            description=n.reason,
            category="network_behavior",
            severity=_norm_sev(n.severity),
            risk_score=65.0 if n.severity == "high" else 40.0,
            affected_asset=n.dst_ip or n.interface,
            related_ip=ip,
            cve_id=None,
            detected_at=n.timestamp,
            recommended_action=f"Inspect traffic on {n.interface} ({n.src_ip or 'local'} -> {n.dst_ip or 'remote'}).",
            ti_malicious=bool(ip and ip in malicious_ips),
        )
        if row:
            newly_created.append(row)

    # 5. Step 5C ML Threat Detection (High/Critical or Consensus Anomaly)
    ml_rows = db.scalars(
        select(InferenceLog).where(
            (InferenceLog.risk_tier.in_(["High", "Critical"])) | (InferenceLog.consensus_anomaly.is_(True))
        ).order_by(InferenceLog.created_at.desc()).limit(100)
    ).all()
    for m in ml_rows:
        row = _create_alert_if_new(
            db,
            existing_keys,
            source_module="ML Threat Detection",
            source_ref=f"INF_{m.id}",
            title=f"ML Detection: {m.risk_tier} risk session {m.session_id}",
            description=f"Best model {m.best_model} flagged session {m.session_id} (risk_score={m.risk_score:.1f}).",
            category="ml_intrusion",
            severity="Critical" if m.risk_tier == "Critical" else ("High" if m.risk_tier == "High" else "Medium"),
            risk_score=float(m.risk_score),
            affected_asset=m.session_id,
            related_ip=None,
            cve_id=None,
            detected_at=m.created_at,
            recommended_action="Inspect session features in Session Inspector or escalate to Incident Response.",
        )
        if row:
            newly_created.append(row)

    # 6. Step 5E Threat Intelligence Malicious IOCs
    for ti in db.scalars(select(ThreatIntelCache).where(ThreatIntelCache.verdict == "malicious")).all():
        row = _create_alert_if_new(
            db,
            existing_keys,
            source_module="Threat Intelligence",
            source_ref=f"TI_{ti.id}",
            title=f"Malicious IOC ({ti.indicator_type}): {ti.indicator}",
            description=f"Provider {ti.provider} reported malicious verdict for {ti.indicator}.",
            category="ioc_match",
            severity="High",
            risk_score=75.0,
            affected_asset=ti.indicator,
            related_ip=ti.indicator if ti.indicator_type == "ip" else None,
            cve_id=None,
            detected_at=ti.lookup_timestamp,
            recommended_action=f"Audit sessions and network logs for indicator {ti.indicator}.",
            ti_malicious=True,
        )
        if row:
            newly_created.append(row)

    # 7. Step 5I Critical Security Posture Snapshot (< 40)
    latest_snap = db.scalar(select(SecurityPostureSnapshot).order_by(SecurityPostureSnapshot.created_at.desc()))
    if latest_snap and latest_snap.security_score < 40.0:
        row = _create_alert_if_new(
            db,
            existing_keys,
            source_module="Security Posture",
            source_ref=latest_snap.snapshot_id,
            title=f"Critical Security Posture Score ({latest_snap.security_score}/100)",
            description=f"Posture snapshot {latest_snap.snapshot_id} dropped into Critical tier ({latest_snap.critical_risks} critical risks).",
            category="posture",
            severity="Critical",
            risk_score=95.0,
            affected_asset="Organization Posture",
            related_ip=None,
            cve_id=None,
            detected_at=latest_snap.created_at,
            recommended_action="Review Security Posture register and remediate active Critical risks.",
        )
        if row:
            newly_created.append(row)

    if newly_created:
        db.flush()
        _execute_safe_workflows(db, newly_created)

    db.commit()
    return db.scalars(select(SecOpsAlert).order_by(SecOpsAlert.priority_score.desc(), SecOpsAlert.detected_at.desc())).all()


def run_correlation_engine(db: Session) -> list[SecOpsCorrelationItem]:
    """
    Correlate alerts sharing concrete indicators (related_ip, affected_asset, cve_id,
    related_incident_id, or same category within a 30-minute window).
    """
    alerts = db.scalars(select(SecOpsAlert)).all()
    groups: dict[tuple[str, str], list[SecOpsAlert]] = {}

    for a in alerts:
        if a.related_ip:
            groups.setdefault(("related_ip", a.related_ip), []).append(a)
        if a.affected_asset and a.affected_asset not in ("SOC Case", "Organization Posture", "Manual CVE Assessment"):
            groups.setdefault(("asset", a.affected_asset), []).append(a)
        if a.cve_id:
            groups.setdefault(("cve", a.cve_id), []).append(a)
        if a.related_incident_id:
            groups.setdefault(("incident", a.related_incident_id), []).append(a)

    # Category + 30-min window correlation (only when >= 2 distinct alerts share same category within 30 mins)
    by_cat: dict[str, list[SecOpsAlert]] = {}
    for a in alerts:
        by_cat.setdefault(a.category, []).append(a)
    for cat, items in by_cat.items():
        if len(items) < 2:
            continue
        sorted_items = sorted(items, key=lambda x: _norm_dt(x.detected_at))
        span = _norm_dt(sorted_items[-1].detected_at) - _norm_dt(sorted_items[0].detected_at)
        if span <= timedelta(minutes=30):
            groups.setdefault(("category_window", f"{cat} (<=30m)"), []).extend(sorted_items)

    # Rebuild correlation records cleanly
    existing_corrs = {
        (c.indicator_type, c.indicator_value): c
        for c in db.scalars(select(SecOpsCorrelation)).all()
    }
    results: list[SecOpsCorrelationItem] = []

    net_rule = db.scalar(select(SecOpsWorkflowRule).where(SecOpsWorkflowRule.trigger_type == "repeated_network"))

    for (ind_type, ind_val), matched in groups.items():
        unique_ids = list(dict.fromkeys(m.alert_id for m in matched))
        if len(unique_ids) < 2:
            continue
        max_sev = max((m.severity for m in matched), key=lambda s: SEV_RANK.get(s, 0))
        conf = "high" if ind_type in ("related_ip", "cve", "incident") else "medium"
        reason = f"{len(unique_ids)} alerts share {ind_type}='{ind_val}' across modules ({', '.join(sorted({m.source_module for m in matched}))})."
        rec_inv = f"Investigate all {len(unique_ids)} alerts sharing {ind_type}='{ind_val}' and verify if a single incident links them."

        corr = existing_corrs.get((ind_type, ind_val))
        if corr is None:
            corr = SecOpsCorrelation(
                correlation_id=f"CORR_{uuid.uuid4().hex[:10].upper()}",
                indicator_type=ind_type,
                indicator_value=ind_val[:128],
                reason=reason,
                confidence=conf,
                combined_severity=max_sev,
                alert_ids_json=json.dumps(unique_ids),
                recommended_investigation=rec_inv,
                updated_at=_now_utc(),
            )
            db.add(corr)
            if ind_type == "category_window" and "network" in ind_val and net_rule and net_rule.enabled:
                net_rule.execution_count += 1
                net_rule.last_executed_at = _now_utc()
        else:
            corr.reason = reason
            corr.confidence = conf
            corr.combined_severity = max_sev
            corr.alert_ids_json = json.dumps(unique_ids)
            corr.updated_at = _now_utc()

        results.append(
            SecOpsCorrelationItem(
                correlation_id=corr.correlation_id,
                indicator_type=corr.indicator_type,
                indicator_value=corr.indicator_value,
                reason=corr.reason,
                confidence=corr.confidence,
                combined_severity=corr.combined_severity,
                alert_ids=unique_ids,
                recommended_investigation=corr.recommended_investigation,
                updated_at=_norm_dt(corr.updated_at),
            )
        )

    db.commit()
    return results


def build_secops_overview(db: Session) -> SecOpsOverviewResponse:
    alerts = sync_and_collect_alerts(db)
    run_correlation_engine(db)

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    mod_counts: dict[str, int] = {}
    stat_counts = {"New": 0, "Acknowledged": 0, "Investigating": 0, "Escalated": 0, "Resolved": 0, "False Positive": 0}
    cat_counts: dict[str, int] = {}
    trend_buckets: dict[str, int] = {}
    res_buckets: dict[str, int] = {}

    for a in alerts:
        sev_counts[a.severity] = sev_counts.get(a.severity, 0) + 1
        mod_counts[a.source_module] = mod_counts.get(a.source_module, 0) + 1
        stat_counts[a.status] = stat_counts.get(a.status, 0) + 1
        cat_counts[a.category] = cat_counts.get(a.category, 0) + 1
        day = _norm_dt(a.detected_at).strftime("%Y-%m-%d")
        trend_buckets[day] = trend_buckets.get(day, 0) + 1
        if a.status in ("Resolved", "False Positive"):
            r_day = _norm_dt(a.updated_at).strftime("%Y-%m-%d")
            res_buckets[r_day] = res_buckets.get(r_day, 0) + 1

    unread = len(db.scalars(select(SecOpsNotification).where(SecOpsNotification.is_read.is_(False))).all())

    return SecOpsOverviewResponse(
        total_alerts=len(alerts),
        critical_alerts=sev_counts["Critical"],
        high_alerts=sev_counts["High"],
        medium_alerts=sev_counts["Medium"],
        low_alerts=sev_counts["Low"],
        unacknowledged_alerts=stat_counts["New"],
        investigating_alerts=stat_counts["Investigating"] + stat_counts["Acknowledged"] + stat_counts["Escalated"],
        resolved_alerts=stat_counts["Resolved"] + stat_counts["False Positive"],
        severity_counts=sev_counts,
        module_counts=mod_counts,
        status_counts=stat_counts,
        category_counts=cat_counts,
        trends=[{"date": k, "count": v} for k, v in sorted(trend_buckets.items())[-14:]],
        resolution_trends=[{"date": k, "count": v} for k, v in sorted(res_buckets.items())[-14:]],
        unread_notifications=unread,
    )


def get_alert_detail(db: Session, alert_id: str) -> SecOpsAlertDetailResponse | None:
    row = db.scalar(select(SecOpsAlert).where(SecOpsAlert.alert_id == alert_id))
    if row is None:
        return None
    notes = db.scalars(
        select(SecOpsAlertNote).where(SecOpsAlertNote.alert_id == alert_id).order_by(SecOpsAlertNote.created_at.desc())
    ).all()
    history = db.scalars(
        select(SecOpsAlertHistory).where(SecOpsAlertHistory.alert_id == alert_id).order_by(SecOpsAlertHistory.timestamp.desc())
    ).all()
    corrs_raw = db.scalars(select(SecOpsCorrelation)).all()
    matched_corrs: list[SecOpsCorrelationItem] = []
    related_ids: set[str] = set()
    for c in corrs_raw:
        ids = json.loads(c.alert_ids_json or "[]")
        if alert_id in ids:
            matched_corrs.append(
                SecOpsCorrelationItem(
                    correlation_id=c.correlation_id,
                    indicator_type=c.indicator_type,
                    indicator_value=c.indicator_value,
                    reason=c.reason,
                    confidence=c.confidence,
                    combined_severity=c.combined_severity,
                    alert_ids=ids,
                    recommended_investigation=c.recommended_investigation,
                    updated_at=_norm_dt(c.updated_at),
                )
            )
            related_ids.update(i for i in ids if i != alert_id)

    related_events = (
        db.scalars(select(SecOpsAlert).where(SecOpsAlert.alert_id.in_(list(related_ids)))).all()
        if related_ids
        else []
    )
    base = SecOpsAlertItem.model_validate(row)
    return SecOpsAlertDetailResponse(
        **base.model_dump(),
        notes=[SecOpsAlertNoteItem.model_validate(n) for n in notes],
        history=[SecOpsAlertHistoryItem.model_validate(h) for h in history],
        correlations=matched_corrs,
        related_events=[SecOpsAlertItem.model_validate(r) for r in related_events],
    )


def update_alert(db: Session, alert_id: str, req: SecOpsAlertUpdateRequest) -> SecOpsAlertDetailResponse | None:
    row = db.scalar(select(SecOpsAlert).where(SecOpsAlert.alert_id == alert_id))
    if row is None:
        return None
    changes: list[str] = []
    if req.status is not None and req.status != row.status:
        changes.append(f"status: {row.status} -> {req.status}")
        row.status = req.status
        if req.status in ("Resolved", "False Positive"):
            _add_notification(
                db,
                alert_id,
                row.severity,
                f"Alert {req.status}: {row.title[:100]}",
                f"Alert {alert_id} marked {req.status}.",
            )
    if req.resolution_notes is not None and req.resolution_notes.strip():
        row.resolution_notes = req.resolution_notes.strip()
        changes.append("updated resolution notes")
    if changes:
        row.updated_at = _now_utc()
        _add_history(db, alert_id, "status_change", "; ".join(changes), actor=req.actor)
        db.commit()
    return get_alert_detail(db, alert_id)


def assign_alert(db: Session, alert_id: str, req: SecOpsAlertAssignRequest) -> SecOpsAlertDetailResponse | None:
    row = db.scalar(select(SecOpsAlert).where(SecOpsAlert.alert_id == alert_id))
    if row is None:
        return None
    assignee = req.assigned_to.strip()
    row.assigned_to = assignee
    row.updated_at = _now_utc()
    _add_history(db, alert_id, "assigned", f"Assigned to {assignee}", actor=req.actor)
    _add_notification(db, alert_id, row.severity, f"Assigned to {assignee}", f"Alert {alert_id} assigned to {assignee}.")
    db.commit()
    return get_alert_detail(db, alert_id)


def add_alert_note(db: Session, alert_id: str, req: SecOpsAlertNoteRequest) -> SecOpsAlertDetailResponse | None:
    row = db.scalar(select(SecOpsAlert).where(SecOpsAlert.alert_id == alert_id))
    if row is None:
        return None
    author = req.author.strip() if req.author and req.author.strip() else None
    db.add(SecOpsAlertNote(alert_id=alert_id, author=author, content=req.content.strip()))
    row.updated_at = _now_utc()
    _add_history(db, alert_id, "note_added", f"Added note ({author or 'Analyst'})", actor=author)
    db.commit()
    return get_alert_detail(db, alert_id)


def escalate_alert(db: Session, alert_id: str, req: SecOpsAlertEscalateRequest) -> SecOpsAlertDetailResponse | None:
    row = db.scalar(select(SecOpsAlert).where(SecOpsAlert.alert_id == alert_id))
    if row is None:
        return None
    if not row.related_incident_id:
        sev_lower = row.severity.lower()
        if sev_lower not in ("low", "medium", "high", "critical"):
            sev_lower = "medium"
        inc = incident_service.create_incident(
            db,
            IncidentCreateRequest(
                title=(req.title or f"Escalated SecOps Alert: {row.title}")[:200],
                description=row.description[:1900] if len(row.description) >= 5 else f"Escalated from {row.alert_id}",
                category="manual",
                severity=sev_lower,
                assigned_to=row.assigned_to,
            ),
        )
        row.related_incident_id = inc.incident_id
    row.status = "Escalated"
    row.updated_at = _now_utc()
    _add_history(db, alert_id, "escalated", f"Escalated to incident {row.related_incident_id}", actor=req.actor)
    _add_notification(
        db,
        alert_id,
        row.severity,
        f"Alert Escalated: {row.alert_id}",
        f"Escalated to incident {row.related_incident_id}.",
    )
    db.commit()
    return get_alert_detail(db, alert_id)


def link_incident(db: Session, alert_id: str, req: SecOpsLinkIncidentRequest) -> SecOpsAlertDetailResponse | None:
    row = db.scalar(select(SecOpsAlert).where(SecOpsAlert.alert_id == alert_id))
    if row is None:
        return None
    inc = db.scalar(select(SecurityIncident).where(SecurityIncident.incident_id == req.incident_id.strip()))
    if inc is None:
        raise LookupError(f"Incident {req.incident_id} not found")
    row.related_incident_id = inc.incident_id
    row.updated_at = _now_utc()
    _add_history(db, alert_id, "incident_linked", f"Linked to existing incident {inc.incident_id}", actor=req.actor)
    db.commit()
    return get_alert_detail(db, alert_id)


async def explain_alert(db: Session, alert_id: str) -> SecOpsExplainResponse | None:
    detail = get_alert_detail(db, alert_id)
    if detail is None:
        return None
    obs = SecOpsAlertItem.model_validate(detail)
    context = {
        "alert": obs.model_dump(mode="json"),
        "correlations": [c.model_dump(mode="json") for c in detail.correlations],
        "related_events_count": len(detail.related_events),
    }
    prompt = (
        "Analyze the SecOps alert and correlated context in <secops_json>.\n"
        "Distinguish verified evidence from AI hypotheses. Do NOT alter severity or status.\n\n"
        f"<secops_json>\n{json.dumps(context, indent=2, default=str)}\n</secops_json>\n"
    )
    parsed, model_name, status, err = await _run_gemini_structured(prompt, SecOpsExplainPayload)
    if status == "ok":
        _add_history(db, alert_id, "ai_explained", f"Generated Gemini analysis ({model_name})")
        db.commit()
    return SecOpsExplainResponse(
        alert_id=alert_id,
        model_used=model_name,
        request_status=status,
        observed_alert=obs,
        explanation=parsed,
        error=err,
    )


def generate_secops_pdf_report(
    db: Session,
    severity: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
) -> bytes:
    from backend.services.pdf_report_service import generate_secops_enterprise_pdf

    pdf_bytes, _ = generate_secops_enterprise_pdf(
        db=db,
        severity=severity,
        date_from=date_from,
        date_to=date_to,
    )
    return pdf_bytes

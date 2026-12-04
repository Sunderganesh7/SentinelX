"""
Security Incident Response & Case Management Service.
Handles manual and IDS/ML-linked incident creation, duplicate prevention,
audit timeline logging, Gemini explanations, and in-memory PDF report generation.
"""

import json
import uuid
from datetime import datetime, timezone

from fpdf import FPDF
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import (
    IDSAlert,
    IncidentEvidence,
    IncidentNote,
    IncidentTimelineEvent,
    InferenceLog,
    SecurityIncident,
)
from backend.schemas import (
    IncidentAssignRequest,
    IncidentCreateRequest,
    IncidentDetailResponse,
    IncidentEvidenceRequest,
    IncidentExplainPayload,
    IncidentExplainResponse,
    IncidentItem,
    IncidentNoteRequest,
    IncidentUpdateRequest,
)
from backend.services.ai_analyst_service import _run_gemini_structured


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _latin1_safe(text: str | None) -> str:
    """Replace characters unsupported by standard PDF core fonts cleanly."""
    if not text:
        return ""
    return (
        str(text)
        .replace("→", "->")
        .replace("—", "-")
        .replace("–", "-")
        .encode("latin-1", errors="replace")
        .decode("latin-1")
    )


def _add_timeline(db: Session, incident_id: str, event_type: str, summary: str, actor: str | None = None) -> None:
    db.add(
        IncidentTimelineEvent(
            incident_id=incident_id,
            timestamp=_now_utc(),
            event_type=event_type,
            actor=actor,
            summary=summary,
        )
    )


def create_incident(db: Session, req: IncidentCreateRequest) -> IncidentDetailResponse:
    """Create a security incident manually or from an IDS alert / ML inference."""
    source_type = "manual"
    source_ref = None
    title = req.title
    description = req.description
    category = req.category
    severity = req.severity
    initial_evidence = None

    if req.ids_alert_id:
        alert_id = req.ids_alert_id.strip()
        existing = db.scalar(select(SecurityIncident).where(SecurityIncident.source_ref == alert_id))
        if existing:
            raise FileExistsError(f"Incident '{existing.incident_id}' already exists for IDS alert '{alert_id}'")
        alert = db.scalar(select(IDSAlert).where(IDSAlert.alert_id == alert_id))
        if alert is None:
            raise LookupError(f"IDS alert '{alert_id}' not found")
        source_type = "ids_alert"
        source_ref = alert.alert_id
        title = title or f"IDS Alert: {alert.rule_name} ({alert.src_ip or alert.dst_ip or 'local'})"
        description = description or alert.evidence
        category = alert.category
        severity = alert.severity
        initial_evidence = (
            "ids_alert",
            alert.alert_id,
            f"Rule={alert.rule_name}, Src={alert.src_ip}, Dst={alert.dst_ip}, Evidence={alert.evidence}",
        )
    elif req.inference_id is not None:
        ref_key = f"INF_{req.inference_id}"
        existing = db.scalar(select(SecurityIncident).where(SecurityIncident.source_ref == ref_key))
        if existing:
            raise FileExistsError(f"Incident '{existing.incident_id}' already exists for inference #{req.inference_id}")
        log = db.scalar(select(InferenceLog).where(InferenceLog.id == req.inference_id))
        if log is None:
            raise LookupError(f"Inference #{req.inference_id} not found")
        source_type = "ml_inference"
        source_ref = ref_key
        title = title or f"ML Detection: {log.session_id} ({log.best_model}: {'Attack' if log.best_prediction == 1 else 'Normal'})"
        description = description or (
            f"Live ML inference #{log.id} on session {log.session_id}: "
            f"{log.best_model} prob={log.best_probability:.4f}, Risk={log.risk_score:.1f}/100 ({log.risk_tier})."
        )
        category = "ml_intrusion"
        if log.risk_tier.lower() in ("low", "medium", "high", "critical"):
            severity = log.risk_tier.lower()
        initial_evidence = (
            "ml_inference",
            str(log.id),
            f"Session={log.session_id}, Best={log.best_model} ({log.best_probability:.4f}), Risk={log.risk_score:.1f} ({log.risk_tier})",
        )
    else:
        if not title or not description:
            raise ValueError("title and description are required when creating a manual incident")

    incident_id = f"INC_{uuid.uuid4().hex[:10].upper()}"
    inc = SecurityIncident(
        incident_id=incident_id,
        title=title.strip(),
        description=description.strip(),
        category=category,
        severity=severity,
        status="Open",
        source_type=source_type,
        source_ref=source_ref,
        assigned_to=req.assigned_to.strip() if req.assigned_to else None,
    )
    db.add(inc)
    _add_timeline(db, incident_id, "created", f"Incident created ({source_type})", actor=req.assigned_to)
    if initial_evidence:
        ev_type, ev_ref, ev_sum = initial_evidence
        db.add(
            IncidentEvidence(
                incident_id=incident_id,
                evidence_type=ev_type,
                reference_id=ev_ref,
                summary=ev_sum,
            )
        )
        _add_timeline(db, incident_id, "evidence_added", f"Linked {ev_type}: {ev_ref}")

    db.commit()
    return get_incident_detail(db, incident_id)


def get_incident_detail(db: Session, incident_id: str) -> IncidentDetailResponse | None:
    inc = db.scalar(select(SecurityIncident).where(SecurityIncident.incident_id == incident_id))
    if inc is None:
        return None
    notes = db.scalars(
        select(IncidentNote).where(IncidentNote.incident_id == incident_id).order_by(IncidentNote.created_at.desc())
    ).all()
    evidence = db.scalars(
        select(IncidentEvidence).where(IncidentEvidence.incident_id == incident_id).order_by(IncidentEvidence.created_at.desc())
    ).all()
    timeline = db.scalars(
        select(IncidentTimelineEvent).where(IncidentTimelineEvent.incident_id == incident_id).order_by(IncidentTimelineEvent.timestamp.desc(), IncidentTimelineEvent.id.desc())
    ).all()
    base_data = IncidentItem.model_validate(inc).model_dump()
    return IncidentDetailResponse(
        **base_data,
        notes=notes,
        evidence=evidence,
        timeline=timeline,
    )


def update_incident(db: Session, incident_id: str, req: IncidentUpdateRequest) -> IncidentDetailResponse | None:
    inc = db.scalar(select(SecurityIncident).where(SecurityIncident.incident_id == incident_id))
    if inc is None:
        return None

    changes = []
    if req.status is not None and req.status != inc.status:
        changes.append(f"Status: {inc.status} -> {req.status}")
        inc.status = req.status
    if req.severity is not None and req.severity != inc.severity:
        changes.append(f"Severity: {inc.severity} -> {req.severity}")
        inc.severity = req.severity
    if req.resolution_summary is not None:
        inc.resolution_summary = req.resolution_summary.strip()
        changes.append("Updated resolution summary")

    if changes:
        _add_timeline(db, incident_id, "status_change", "; ".join(changes), actor=req.actor)
        db.commit()
    return get_incident_detail(db, incident_id)


def assign_incident(db: Session, incident_id: str, req: IncidentAssignRequest) -> IncidentDetailResponse | None:
    inc = db.scalar(select(SecurityIncident).where(SecurityIncident.incident_id == incident_id))
    if inc is None:
        return None
    inc.assigned_to = req.assigned_to.strip()
    _add_timeline(db, incident_id, "assigned", f"Assigned to {inc.assigned_to}", actor=req.actor)
    db.commit()
    return get_incident_detail(db, incident_id)


def add_note(db: Session, incident_id: str, req: IncidentNoteRequest) -> IncidentDetailResponse | None:
    inc = db.scalar(select(SecurityIncident).where(SecurityIncident.incident_id == incident_id))
    if inc is None:
        return None
    db.add(IncidentNote(incident_id=incident_id, author=req.author, content=req.content.strip()))
    _add_timeline(db, incident_id, "note_added", f"Note added: {req.content.strip()[:80]}", actor=req.author)
    db.commit()
    return get_incident_detail(db, incident_id)


def add_evidence(db: Session, incident_id: str, req: IncidentEvidenceRequest) -> IncidentDetailResponse | None:
    inc = db.scalar(select(SecurityIncident).where(SecurityIncident.incident_id == incident_id))
    if inc is None:
        return None
    db.add(
        IncidentEvidence(
            incident_id=incident_id,
            evidence_type=req.evidence_type,
            reference_id=req.reference_id.strip(),
            summary=req.summary.strip(),
            added_by=req.added_by,
        )
    )
    _add_timeline(
        db,
        incident_id,
        "evidence_added",
        f"Attached {req.evidence_type} ({req.reference_id.strip()})",
        actor=req.added_by,
    )
    db.commit()
    return get_incident_detail(db, incident_id)


async def explain_incident(db: Session, incident_id: str) -> IncidentExplainResponse | None:
    detail = get_incident_detail(db, incident_id)
    if detail is None:
        return None

    obs_item = IncidentItem.model_validate(detail)
    context_json = json.dumps(detail.model_dump(mode="json"), indent=2, default=str)
    prompt = (
        "Explain the following security incident using ONLY the untrusted case record in <evidence_json>.\n"
        "Separate observed facts from advisory recommendations. Do NOT modify severity/status or invent findings.\n\n"
        f"<evidence_json>\n{context_json}\n</evidence_json>\n"
    )
    parsed, model_name, status, err = await _run_gemini_structured(prompt, IncidentExplainPayload)
    if status == "ok":
        _add_timeline(db, incident_id, "ai_explained", f"Generated AI explanation ({model_name})")
        db.commit()

    return IncidentExplainResponse(
        incident_id=incident_id,
        model_used=model_name,
        request_status=status,
        observed_incident=obs_item,
        explanation=parsed,
        error=err,
    )


def generate_pdf_report(db: Session, incident_id: str) -> bytes | None:
    """Generate an in-memory enterprise PDF incident report via SentinelXPDF."""
    from backend.services.pdf_report_service import generate_incident_enterprise_pdf

    pdf_bytes, _ = generate_incident_enterprise_pdf(db, incident_id)
    return pdf_bytes

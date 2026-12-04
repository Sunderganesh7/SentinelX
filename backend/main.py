"""FastAPI application entrypoint for CyberRiskAI backend (Step 1)."""

import asyncio
import csv
import hmac
import io
import json
import logging
import math
import os
import time
from contextlib import asynccontextmanager
from typing import Literal, Optional

import numpy as np
from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError
from sqlalchemy import func, select, text, union_all
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from backend.config import settings
from backend.db import SessionLocal, get_db, init_db
from backend.models import (
    AssetInventory,
    HistoricalSession,
    IDSAlert,
    IDSRuleConfig,
    IncidentTimelineEvent,
    InferenceLog,
    SecOpsAlert,
    SecOpsNotification,
    SecOpsWorkflowRule,
    SecurityIncident,
    SecurityPostureSnapshot,
    SubmittedSession,
    ThreatIntelCache,
    UploadedDatasetSession,
    VulnerabilityFinding,
    VulnerabilityScan,
)
from backend.schemas import (
    AIAnalyzeRequest,
    AIAnalyzeResponse,
    AIChatRequest,
    AIChatResponse,
    AIExplainSessionRequest,
    AIInvestigationReportRequest,
    AIInvestigationReportResponse,
    AIStatusResponse,
    AssetCreateRequest,
    AssetItem,
    AssetPostureItem,
    CsvPredictResponse,
    CsvRowError,
    CsvRowSuccess,
    HealthResponse,
    IDSAlertExplainResponse,
    IDSAlertItem,
    IDSAlertUpdateRequest,
    IDSAuthLogBatchRequest,
    IDSRuleItem,
    IDSRuleUpdateRequest,
    IDSStatisticsResponse,
    IDSStatusResponse,
    IncidentAssignRequest,
    IncidentCreateRequest,
    IncidentDetailResponse,
    IncidentEvidenceRequest,
    IncidentExplainResponse,
    IncidentItem,
    IncidentNoteRequest,
    IncidentStatisticsResponse,
    IncidentTimelineItem,
    IncidentUpdateRequest,
    NVDSearchResponse,
    NetworkEventItem,
    NetworkInterfaceInfo,
    NetworkStartRequest,
    NetworkStatisticsResponse,
    NetworkStatusResponse,
    PaginatedIDSAlertsResponse,
    PaginatedIncidentsResponse,
    PaginatedRisksResponse,
    PaginatedSecOpsAlertsResponse,
    PaginatedSessionsResponse,
    PaginatedVulnerabilitiesResponse,
    PostureSnapshotItem,
    PredictRequest,
    PredictResponse,
    SecOpsAlertAssignRequest,
    SecOpsAlertDetailResponse,
    SecOpsAlertEscalateRequest,
    SecOpsAlertItem,
    SecOpsAlertNoteRequest,
    SecOpsAlertUpdateRequest,
    SecOpsCorrelationItem,
    SecOpsExplainResponse,
    SecOpsLinkIncidentRequest,
    SecOpsNotificationItem,
    SecOpsNotificationUpdateRequest,
    SecOpsOverviewResponse,
    SecOpsWorkflowRuleItem,
    SecOpsWorkflowUpdateRequest,
    SecurityPostureExplainResponse,
    SecurityPostureOverviewResponse,
    SecurityRecommendationItem,
    SecurityScoreBreakdown,
    SessionRecord,
    ThreatIntelHistoryItem,
    ThreatIntelProviderStatus,
    ThreatIntelResponse,
    ThreatIntelStatusResponse,
    UploadedDatasetListResponse,
    UploadedDatasetSummary,
    UploadedDatasetUploadResponse,
    VulnerabilityDetailResponse,
    VulnerabilityExplainResponse,
    VulnerabilityItem,
    VulnerabilityNoteRequest,
    VulnerabilityScanItem,
    VulnerabilityScanRequest,
    VulnerabilityStatisticsResponse,
    VulnerabilityUpdateRequest,
)
from backend.seed import seed_historical_sessions
from backend.services.ai_analyst_service import (
    analyze_inference,
    chat_with_analyst,
    explain_session,
    generate_investigation_report,
)
from backend.services.ml_service import ml_service
from backend.services.network_monitor_service import network_monitor_service
from backend.services.ids_service import BRUTE_FORCE_NOTE, SYN_FLOOD_NOTE, ids_service, init_ids_rules
from backend.services import dataset_service, incident_service, integration_health_service, pdf_report_service, secops_service, security_posture_service, vulnerability_service
from backend.services.threat_intel_service import (
    SlidingWindowRateLimiter,
    lookup_domain,
    lookup_hash,
    lookup_ip,
)


def validate_production_security() -> None:
    """Fail closed at startup if APP_ENV=production without a strong SOC_API_KEY."""
    if settings.app_env != "production":
        return
    key = (settings.soc_api_key or "").strip()
    if len(key) < 16 or key.lower().startswith(("your-", "change-me", "replace-")):
        security_logger.critical("Startup aborted: APP_ENV=production requires a strong SOC_API_KEY (min 16 chars)")
        raise RuntimeError("Production startup refused: SOC_API_KEY must be configured (min 16 characters).")


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Validate production security, initialize SQLite tables, and load ML models on startup."""
    validate_production_security()
    init_db()
    db = SessionLocal()
    try:
        seed_historical_sessions(db)
        init_ids_rules(db)
    finally:
        db.close()
    ml_service.load()
    yield
    network_monitor_service.stop()


app = FastAPI(
    title="CyberRiskAI API",
    version="0.1.0",
    description="FastAPI backend for the CyberRiskAI investigation platform.",
    lifespan=lifespan,
)

app.add_middleware(GZipMiddleware, minimum_size=1000)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-API-Key", "X-Client-Token", "Accept"],
    expose_headers=["Content-Disposition"],
)

security_logger = logging.getLogger("cyberrisk.security")
MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024  # 10 MB global request guard


@app.middleware("http")
async def security_hardening_middleware(request: Request, call_next):
    """Enforce request size limits and attach HTTP security headers."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_REQUEST_BODY_BYTES:
                return JSONResponse(status_code=413, content={"detail": "Request payload too large"})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header"})

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'"
    )
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.exception_handler(Exception)
async def safe_unhandled_exception_handler(request: Request, exc: Exception):
    """Prevent internal stack trace exposure in API error responses."""
    safe_path = request.url.path.replace("\n", "").replace("\r", "")
    security_logger.error("Unhandled exception on %s: %s", safe_path, type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


def _apply_filters(stmt, model, search: Optional[str], risk_tier: str, protocol: str, attack: str):
    """Apply validated filter predicates using parameterized SQLAlchemy expressions."""
    if search:
        stmt = stmt.where(model.session_id.contains(search.strip(), autoescape=True))
    if risk_tier != "All":
        stmt = stmt.where(model.risk_tier == risk_tier)
    if protocol != "All":
        stmt = stmt.where(model.protocol_type == protocol)
    if attack == "Attack":
        stmt = stmt.where(model.attack_detected == 1)
    elif attack == "Normal":
        stmt = stmt.where(model.attack_detected == 0)
    return stmt


@app.get("/api/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    """Verify database connectivity and report seeded session counts."""
    db.execute(text("SELECT 1"))
    hist_count = db.scalar(select(func.count()).select_from(HistoricalSession)) or 0
    sub_count = db.scalar(select(func.count()).select_from(SubmittedSession)) or 0
    return HealthResponse(
        status="ok",
        database="connected",
        historical_sessions_count=hist_count,
        submitted_sessions_count=sub_count,
    )


_OVERVIEW_CACHE: dict[str, object] = {"ts": 0.0, "data": None}


@app.get("/api/overview")
def get_overview(db: Session = Depends(get_db)) -> dict:
    """Compute real-time Overview KPIs and chart distributions from SQLite."""
    now_ts = time.monotonic()
    if _OVERVIEW_CACHE["data"] is not None and (now_ts - float(_OVERVIEW_CACHE["ts"])) < 60.0:
        return _OVERVIEW_CACHE["data"]  # type: ignore[return-value]

    rows = db.execute(
        select(
            HistoricalSession.attack_detected,
            HistoricalSession.risk_score,
            HistoricalSession.risk_tier,
            HistoricalSession.protocol_type,
            HistoricalSession.encryption_used,
            HistoricalSession.browser_type,
            HistoricalSession.unusual_time_access,
            HistoricalSession.consensus_anomaly,
        )
    ).all()

    total = len(rows)
    if total == 0:
        raise HTTPException(status_code=503, detail="No historical session data available")

    attacks = sum(1 for r in rows if r.attack_detected == 1)
    normal = total - attacks
    avg_risk = round(sum(r.risk_score for r in rows) / total, 2)
    high_crit = sum(1 for r in rows if r.risk_tier in ("High", "Critical"))
    consensus = sum(1 for r in rows if r.consensus_anomaly)
    unusual = sum(1 for r in rows if r.unusual_time_access == 1)
    no_enc = sum(1 for r in rows if r.encryption_used == "None")

    best_model = ml_service.best_model_name
    best_metrics = ml_service.metrics_summary.get(best_model, {})

    kpis = {
        "totalSessions": total,
        "attackSessions": attacks,
        "normalSessions": normal,
        "attackRatePct": round(attacks / total * 100, 2),
        "avgRiskScore": avg_risk,
        "highCriticalPct": round(high_crit / total * 100, 2),
        "bestModel": best_model,
        "bestModelAuc": best_metrics.get("roc_auc", 0),
        "bestModelF1": best_metrics.get("f1_attack", 0),
        "consensusAnomalies": consensus,
        "unusualTimePct": round(unusual / total * 100, 2),
        "noEncryptionPct": round(no_enc / total * 100, 2),
    }

    def _group_stats(attr: str, key_name: str) -> list[dict]:
        buckets: dict[str, list[int]] = {}
        for r in rows:
            val = getattr(r, attr)
            if val not in buckets:
                buckets[val] = [0, 0]
            buckets[val][0] += 1
            buckets[val][1] += 1 if r.attack_detected == 1 else 0
        return [
            {
                key_name: k,
                "total": tot,
                "attacks": atk,
                "rate": round(atk / tot * 100, 2) if tot else 0.0,
            }
            for k, (tot, atk) in buckets.items()
        ]

    tier_order = ["Low", "Medium", "High", "Critical"]
    tier_counts = {t: 0 for t in tier_order}
    for r in rows:
        if r.risk_tier in tier_counts:
            tier_counts[r.risk_tier] += 1

    bins = np.linspace(0, 100, 41)
    norm_scores = [r.risk_score for r in rows if r.attack_detected == 0]
    atk_scores = [r.risk_score for r in rows if r.attack_detected == 1]
    n_hist, _ = np.histogram(norm_scores, bins=bins)
    a_hist, _ = np.histogram(atk_scores, bins=bins)

    result = {
        "kpis": kpis,
        "overview": {
            "attackDistribution": [
                {"name": "Normal", "value": normal},
                {"name": "Attack", "value": attacks},
            ],
            "protocolStats": _group_stats("protocol_type", "protocol"),
            "riskTierCounts": [{"tier": t, "count": tier_counts[t]} for t in tier_order],
            "encryptionStats": _group_stats("encryption_used", "type"),
            "browserStats": _group_stats("browser_type", "browser"),
            "riskHistogram": {
                "bins": [round(float((bins[i] + bins[i + 1]) / 2), 1) for i in range(len(bins) - 1)],
                "normal": n_hist.tolist(),
                "attack": a_hist.tolist(),
            },
        },
    }
    _OVERVIEW_CACHE["ts"] = time.monotonic()
    _OVERVIEW_CACHE["data"] = result
    return result


def _select_columns(model):
    return select(
        model.session_id,
        model.network_packet_size,
        model.protocol_type,
        model.login_attempts,
        model.session_duration,
        model.encryption_used,
        model.ip_reputation_score,
        model.failed_logins,
        model.browser_type,
        model.unusual_time_access,
        model.attack_detected,
        model.risk_score,
        model.risk_tier,
        model.iso_anomaly,
        model.iso_anomaly_score,
        model.lof_anomaly,
        model.lof_anomaly_score,
        model.consensus_anomaly,
        model.source,
        model.created_at,
    )


@app.get("/api/sessions", response_model=PaginatedSessionsResponse)
def list_sessions(
    search: Optional[str] = Query(default=None, max_length=64),
    risk_tier: Literal["All", "Low", "Medium", "High", "Critical"] = Query(default="All"),
    protocol: Literal["All", "TCP", "UDP", "ICMP"] = Query(default="All"),
    attack: Literal["All", "Attack", "Normal"] = Query(default="All"),
    source: Literal["all", "historical", "uploaded", "manual"] = Query(default="historical"),
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=15, ge=1, le=100),
    db: Session = Depends(get_db),
) -> PaginatedSessionsResponse:
    """Return paginated, filtered sessions from historical and/or submitted tables."""
    offset = (page - 1) * per_page

    if source == "historical":
        base_stmt = _apply_filters(_select_columns(HistoricalSession), HistoricalSession, search, risk_tier, protocol, attack)
        count_stmt = _apply_filters(select(func.count()).select_from(HistoricalSession), HistoricalSession, search, risk_tier, protocol, attack)
        total = db.scalar(count_stmt) or 0
        rows = db.execute(base_stmt.order_by(HistoricalSession.session_id.asc()).offset(offset).limit(per_page)).mappings().all()
    elif source in ("uploaded", "manual"):
        base_stmt = _apply_filters(_select_columns(SubmittedSession), SubmittedSession, search, risk_tier, protocol, attack).where(SubmittedSession.source == source)
        count_stmt = _apply_filters(select(func.count()).select_from(SubmittedSession), SubmittedSession, search, risk_tier, protocol, attack).where(SubmittedSession.source == source)
        total = db.scalar(count_stmt) or 0
        rows = db.execute(base_stmt.order_by(SubmittedSession.created_at.desc()).offset(offset).limit(per_page)).mappings().all()
    else:
        hist_q = _apply_filters(_select_columns(HistoricalSession), HistoricalSession, search, risk_tier, protocol, attack)
        sub_q = _apply_filters(_select_columns(SubmittedSession), SubmittedSession, search, risk_tier, protocol, attack)
        combined = union_all(hist_q, sub_q).subquery()
        total = db.scalar(select(func.count()).select_from(combined)) or 0
        rows = db.execute(select(combined).order_by(combined.c.session_id.asc()).offset(offset).limit(per_page)).mappings().all()

    total_pages = math.ceil(total / per_page) if total > 0 else 0
    items = [SessionRecord.model_validate(dict(r)) for r in rows]

    return PaginatedSessionsResponse(
        items=items,
        total=total,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
        source=source,
    )


@app.post("/api/predict", response_model=PredictResponse)
def predict_session(payload: PredictRequest, db: Session = Depends(get_db)) -> PredictResponse:
    """
    Run live ML classification (RF, XGBoost, LR, Ensemble), fixed-bound risk scoring,
    and anomaly detection on a submitted session, and persist to SQLite.
    """
    if payload.session_id:
        existing_sub = db.scalar(
            select(SubmittedSession.session_id).where(SubmittedSession.session_id == payload.session_id)
        )
        existing_hist = db.scalar(
            select(HistoricalSession.session_id).where(HistoricalSession.session_id == payload.session_id)
        )
        if existing_sub or existing_hist:
            raise HTTPException(status_code=409, detail=f"session_id '{payload.session_id}' already exists")

    result = ml_service.predict(payload.model_dump())
    preds = result["predictions"]
    best = result["best_model"]
    risk = result["risk"]
    anom = result["anomaly"]

    submitted = SubmittedSession(
        session_id=result["session_id"],
        network_packet_size=payload.network_packet_size,
        protocol_type=payload.protocol_type,
        login_attempts=payload.login_attempts,
        session_duration=payload.session_duration,
        encryption_used=payload.encryption_used,
        ip_reputation_score=payload.ip_reputation_score,
        failed_logins=payload.failed_logins,
        browser_type=payload.browser_type,
        unusual_time_access=payload.unusual_time_access,
        attack_detected=best["prediction"],
        risk_score=risk["risk_score"],
        risk_tier=risk["risk_tier"],
        iso_anomaly=anom["iso_anomaly"],
        iso_anomaly_score=anom["iso_anomaly_score"],
        lof_anomaly=anom["lof_novelty_anomaly"],
        lof_anomaly_score=anom["lof_novelty_score"],
        consensus_anomaly=anom["consensus_anomaly"],
        source=payload.source,
    )

    log_entry = InferenceLog(
        session_id=result["session_id"],
        source=payload.source,
        best_model=best["name"],
        best_prediction=best["prediction"],
        best_probability=best["probability"],
        rf_prediction=preds["RandomForest"]["prediction"],
        rf_probability=preds["RandomForest"]["probability"],
        xgb_prediction=preds["XGBoost"]["prediction"],
        xgb_probability=preds["XGBoost"]["probability"],
        lr_prediction=preds["LogisticRegression"]["prediction"],
        lr_probability=preds["LogisticRegression"]["probability"],
        ensemble_prediction=preds["Ensemble"]["prediction"],
        ensemble_probability=preds["Ensemble"]["probability"],
        risk_score=risk["risk_score"],
        risk_tier=risk["risk_tier"],
        iso_anomaly=anom["iso_anomaly"],
        iso_anomaly_score=anom["iso_anomaly_score"],
        lof_novelty_anomaly=anom["lof_novelty_anomaly"],
        lof_novelty_score=anom["lof_novelty_score"],
        consensus_anomaly=anom["consensus_anomaly"],
        latency_ms=result["latency_ms"],
    )

    db.add(submitted)
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)

    return PredictResponse(inference_id=log_entry.id, source=payload.source, **result)


MAX_CSV_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_CSV_ROWS = 500
REQUIRED_CSV_COLUMNS = {
    "network_packet_size",
    "protocol_type",
    "login_attempts",
    "session_duration",
    "encryption_used",
    "ip_reputation_score",
    "failed_logins",
    "browser_type",
    "unusual_time_access",
}


def _stage_prediction_records(db: Session, payload: PredictRequest, result: dict) -> InferenceLog:
    preds = result["predictions"]
    best = result["best_model"]
    risk = result["risk"]
    anom = result["anomaly"]

    submitted = SubmittedSession(
        session_id=result["session_id"],
        network_packet_size=payload.network_packet_size,
        protocol_type=payload.protocol_type,
        login_attempts=payload.login_attempts,
        session_duration=payload.session_duration,
        encryption_used=payload.encryption_used,
        ip_reputation_score=payload.ip_reputation_score,
        failed_logins=payload.failed_logins,
        browser_type=payload.browser_type,
        unusual_time_access=payload.unusual_time_access,
        attack_detected=best["prediction"],
        risk_score=risk["risk_score"],
        risk_tier=risk["risk_tier"],
        iso_anomaly=anom["iso_anomaly"],
        iso_anomaly_score=anom["iso_anomaly_score"],
        lof_anomaly=anom["lof_novelty_anomaly"],
        lof_anomaly_score=anom["lof_novelty_score"],
        consensus_anomaly=anom["consensus_anomaly"],
        source=payload.source,
    )
    log_entry = InferenceLog(
        session_id=result["session_id"],
        source=payload.source,
        best_model=best["name"],
        best_prediction=best["prediction"],
        best_probability=best["probability"],
        rf_prediction=preds.get("RandomForest", {}).get("prediction", -1),
        rf_probability=preds.get("RandomForest", {}).get("probability", 0.0),
        xgb_prediction=preds.get("XGBoost", {}).get("prediction", -1),
        xgb_probability=preds.get("XGBoost", {}).get("probability", 0.0),
        lr_prediction=preds.get("LogisticRegression", {}).get("prediction", -1),
        lr_probability=preds.get("LogisticRegression", {}).get("probability", 0.0),
        ensemble_prediction=preds.get("Ensemble", {}).get("prediction", -1),
        ensemble_probability=preds.get("Ensemble", {}).get("probability", 0.0),
        risk_score=risk["risk_score"],
        risk_tier=risk["risk_tier"],
        iso_anomaly=anom["iso_anomaly"],
        iso_anomaly_score=anom["iso_anomaly_score"],
        lof_novelty_anomaly=anom["lof_novelty_anomaly"],
        lof_novelty_score=anom["lof_novelty_score"],
        consensus_anomaly=anom["consensus_anomaly"],
        latency_ms=result["latency_ms"],
    )
    db.add(submitted)
    db.add(log_entry)
    return log_entry


def _persist_prediction(db: Session, payload: PredictRequest, result: dict) -> InferenceLog:
    log_entry = _stage_prediction_records(db, payload, result)
    db.commit()
    db.refresh(log_entry)
    return log_entry


@app.post("/api/predict/csv", response_model=CsvPredictResponse)
async def predict_csv(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> CsvPredictResponse:
    """
    Validate and run batch ML inference on an uploaded CSV file.
    Reuses PredictRequest validation, ml_service.predict(), and SQLite persistence.
    """
    raw_filename = (file.filename or "").strip()
    if ".." in raw_filename or "/" in raw_filename or "\\" in raw_filename or "\x00" in raw_filename:
        raise HTTPException(status_code=400, detail="Invalid filename: path traversal characters are not allowed")
    filename = os.path.basename(raw_filename)
    if not filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only .csv files are supported")

    raw_bytes = await file.read(MAX_CSV_BYTES + 1)
    if len(raw_bytes) > MAX_CSV_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"CSV file exceeds maximum allowed size of {MAX_CSV_BYTES // (1024 * 1024)} MB",
        )
    if b"\x00" in raw_bytes:
        raise HTTPException(status_code=400, detail="Invalid binary or null-byte content in CSV file")
    if not raw_bytes.strip():
        raise HTTPException(status_code=400, detail="Uploaded CSV file is empty")

    try:
        text_data = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="CSV file must be UTF-8 encoded") from exc

    reader = csv.DictReader(io.StringIO(text_data))
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="CSV file has no header row")

    headers = {h.strip() for h in reader.fieldnames if h}
    missing_cols = sorted(REQUIRED_CSV_COLUMNS - headers)
    if missing_cols:
        raise HTTPException(
            status_code=400,
            detail=f"Missing required CSV columns: {', '.join(missing_cols)}",
        )

    rows = list(reader)
    if not rows:
        raise HTTPException(status_code=400, detail="CSV file contains a header but no data rows")
    if len(rows) > MAX_CSV_ROWS:
        raise HTTPException(
            status_code=413,
            detail=f"CSV contains {len(rows)} rows; maximum allowed per upload is {MAX_CSV_ROWS}",
        )

    staged: list[tuple[int, dict, InferenceLog, dict]] = []
    errors: list[CsvRowError] = []
    seen_ids: set[str] = set()

    for idx, raw_row in enumerate(rows, start=1):
        if None in raw_row:
            errors.append(
                CsvRowError(
                    row_number=idx,
                    session_id=raw_row.get("session_id") or None,
                    error="Malformed CSV row: extra columns detected",
                )
            )
            continue

        clean_row = {k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in raw_row.items() if k}
        sid = clean_row.get("session_id") or None
        if not clean_row.get("encryption_used"):
            clean_row["encryption_used"] = "None"
        if not clean_row.get("browser_type"):
            clean_row["browser_type"] = "Unknown"

        try:
            raw_uta = clean_row.get("unusual_time_access")
            uta_val = int(raw_uta) if raw_uta not in (None, "") else raw_uta
            payload = PredictRequest(
                session_id=sid,
                network_packet_size=clean_row.get("network_packet_size"),
                protocol_type=clean_row.get("protocol_type"),
                login_attempts=clean_row.get("login_attempts"),
                session_duration=clean_row.get("session_duration"),
                encryption_used=clean_row.get("encryption_used"),
                ip_reputation_score=clean_row.get("ip_reputation_score"),
                failed_logins=clean_row.get("failed_logins"),
                browser_type=clean_row.get("browser_type"),
                unusual_time_access=uta_val,
                source="uploaded",
            )
        except ValidationError as exc:
            first_err = exc.errors()[0]
            loc = ".".join(str(p) for p in first_err.get("loc", []))
            msg = first_err.get("msg", "Invalid row")
            errors.append(CsvRowError(row_number=idx, session_id=sid, error=f"{loc}: {msg}" if loc else msg))
            continue
        except (ValueError, TypeError) as exc:
            errors.append(CsvRowError(row_number=idx, session_id=sid, error=str(exc).splitlines()[0]))
            continue

        if payload.session_id:
            if payload.session_id in seen_ids:
                errors.append(
                    CsvRowError(
                        row_number=idx,
                        session_id=payload.session_id,
                        error_type="duplicate",
                        error="Duplicate session_id in CSV",
                    )
                )
                continue
            existing_sub = db.scalar(
                select(SubmittedSession.session_id).where(SubmittedSession.session_id == payload.session_id)
            )
            existing_hist = db.scalar(
                select(HistoricalSession.session_id).where(HistoricalSession.session_id == payload.session_id)
            )
            if existing_sub or existing_hist:
                errors.append(
                    CsvRowError(
                        row_number=idx,
                        session_id=payload.session_id,
                        error_type="duplicate",
                        error="session_id already exists in database",
                    )
                )
                continue
            seen_ids.add(payload.session_id)

        pred_result = ml_service.predict(payload.model_dump())
        log_entry = _stage_prediction_records(db, payload, pred_result)
        staged.append((
            idx,
            pred_result,
            log_entry,
            {
                "protocol_type": payload.protocol_type,
                "encryption_used": payload.encryption_used,
                "ip_reputation_score": payload.ip_reputation_score,
                "login_attempts": payload.login_attempts,
                "failed_logins": payload.failed_logins,
            },
        ))

    if staged:
        try:
            db.commit()
            for _, _, log_entry, _ in staged:
                db.refresh(log_entry)
        except SQLAlchemyError as exc:
            db.rollback()
            raise HTTPException(status_code=500, detail="Database error while saving CSV batch") from exc

    results = [
        CsvRowSuccess(
            row_number=idx,
            result=PredictResponse(inference_id=log_entry.id, source="uploaded", **pred_result),
            input_summary=summary,
        )
        for idx, pred_result, log_entry, summary in staged
    ]

    duplicate_count = sum(1 for e in errors if e.error_type == "duplicate")
    invalid_count = sum(1 for e in errors if e.error_type == "validation")

    return CsvPredictResponse(
        filename=filename,
        total_rows=len(rows),
        successful_rows=len(results),
        failed_rows=len(errors),
        duplicate_rows=duplicate_count,
        invalid_rows=invalid_count,
        results=results,
        errors=errors,
    )


threat_intel_limiter = SlidingWindowRateLimiter(
    max_requests=settings.threat_intel_rate_limit_requests,
    window_seconds=settings.threat_intel_rate_limit_window_seconds,
)


def _enforce_threat_intel_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    if not threat_intel_limiter.allow(client_ip):
        raise HTTPException(
            status_code=429,
            detail="Threat intelligence lookup rate limit exceeded. Please retry later.",
        )


@app.get("/api/threat-intel/status", response_model=ThreatIntelStatusResponse)
def threat_intel_status() -> ThreatIntelStatusResponse:
    """Report provider configuration status (booleans only, never exposes keys)."""
    return ThreatIntelStatusResponse(
        providers={
            "virustotal": ThreatIntelProviderStatus(
                configured=bool((settings.virustotal_api_key or "").strip()),
                supports=["ip", "domain", "hash"],
            ),
            "abuseipdb": ThreatIntelProviderStatus(
                configured=bool((settings.abuseipdb_api_key or "").strip()),
                supports=["ip"],
            ),
        },
        cache_ttl_seconds=settings.threat_intel_cache_ttl_seconds,
        rate_limit_requests=settings.threat_intel_rate_limit_requests,
        rate_limit_window_seconds=settings.threat_intel_rate_limit_window_seconds,
    )


@app.get("/api/threat-intel/history", response_model=list[ThreatIntelHistoryItem])
def threat_intel_history(
    limit: int = Query(default=15, ge=1, le=50),
    db: Session = Depends(get_db),
) -> list[ThreatIntelHistoryItem]:
    """Return recent cached threat intelligence lookups from SQLite."""
    rows = db.scalars(
        select(ThreatIntelCache)
        .order_by(ThreatIntelCache.lookup_timestamp.desc())
        .limit(limit)
    ).all()
    return [
        ThreatIntelHistoryItem(
            indicator=r.indicator,
            indicator_type=r.indicator_type,
            provider=r.provider,
            verdict=r.verdict,
            score=r.score,
            provider_status=r.provider_status,
            lookup_timestamp=r.lookup_timestamp,
            expires_at=r.expires_at,
        )
        for r in rows
    ]


@app.get("/api/threat-intel/ip/{ip}", response_model=ThreatIntelResponse)
async def threat_intel_ip(
    ip: str,
    _: None = Depends(_enforce_threat_intel_rate_limit),
    db: Session = Depends(get_db),
) -> ThreatIntelResponse:
    """Lookup a public IP address against VirusTotal and AbuseIPDB."""
    try:
        validated_ip, results = await lookup_ip(db, ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


    return ThreatIntelResponse(indicator=validated_ip, indicator_type="ip", results=results)


@app.get("/api/threat-intel/domain/{domain}", response_model=ThreatIntelResponse)
async def threat_intel_domain(
    domain: str,
    _: None = Depends(_enforce_threat_intel_rate_limit),
    db: Session = Depends(get_db),
) -> ThreatIntelResponse:
    """Lookup a domain name against VirusTotal."""
    try:
        validated_domain, results = await lookup_domain(db, domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


    return ThreatIntelResponse(indicator=validated_domain, indicator_type="domain", results=results)


@app.get("/api/threat-intel/hash/{file_hash}", response_model=ThreatIntelResponse)
async def threat_intel_hash(
    file_hash: str,
    _: None = Depends(_enforce_threat_intel_rate_limit),
    db: Session = Depends(get_db),
) -> ThreatIntelResponse:
    """Lookup an MD5, SHA-1, or SHA-256 file hash against VirusTotal."""
    try:
        validated_hash, results = await lookup_hash(db, file_hash)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


    return ThreatIntelResponse(indicator=validated_hash, indicator_type="hash", results=results)


@app.post("/api/ai/analyze", response_model=AIAnalyzeResponse)
async def ai_analyze_inference(
    payload: AIAnalyzeRequest,
    db: Session = Depends(get_db),
) -> AIAnalyzeResponse:
    """
    Run Gemini AI Security Analyst triage on an existing InferenceLog record.
    Context is loaded strictly from SQLite; client-supplied predictions are not accepted.
    """
    result = await analyze_inference(db, payload.inference_id, payload.question)
    if result is None:
        raise HTTPException(status_code=404, detail=f"inference_id {payload.inference_id} not found")
    return result


@app.get("/api/ai/status", response_model=AIStatusResponse)
def ai_status() -> AIStatusResponse:
    """Return Gemini configuration status (never exposes API keys)."""
    return AIStatusResponse(
        configured=bool((settings.gemini_api_key or "").strip()),
        model=settings.gemini_model,
        timeout_seconds=settings.gemini_timeout_seconds,
        max_output_tokens=settings.gemini_max_output_tokens,
    )


@app.post("/api/ai/chat", response_model=AIChatResponse)
async def ai_chat(
    payload: AIChatRequest,
    db: Session = Depends(get_db),
) -> AIChatResponse:
    """Interactive Gemini AI Security Analyst chat grounded in backend SQLite & Threat Intel facts."""
    try:
        return await chat_with_analyst(
            db,
            message=payload.message,
            inference_id=payload.inference_id,
            session_id=payload.session_id,
            ioc_indicator=payload.ioc_indicator,
            ioc_type=payload.ioc_type,
            history=payload.history,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/ai/explain-session", response_model=AIChatResponse)
async def ai_explain_session(
    payload: AIExplainSessionRequest,
    db: Session = Depends(get_db),
) -> AIChatResponse:
    """Explain an existing session's ML predictions, risk score, anomaly findings, and IOC status."""
    if payload.inference_id is None and not (payload.session_id and payload.session_id.strip()):
        raise HTTPException(status_code=400, detail="Either session_id or inference_id is required")
    try:
        return await explain_session(
            db,
            inference_id=payload.inference_id,
            session_id=payload.session_id,
            ioc_indicator=payload.ioc_indicator,
            ioc_type=payload.ioc_type,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/ai/investigation-report", response_model=AIInvestigationReportResponse)
async def ai_investigation_report(
    payload: AIInvestigationReportRequest,
    db: Session = Depends(get_db),
) -> AIInvestigationReportResponse:
    """Generate a structured AI investigation report grounded in backend evidence."""
    try:
        return await generate_investigation_report(
            db,
            inference_id=payload.inference_id,
            session_id=payload.session_id,
            ioc_indicator=payload.ioc_indicator,
            ioc_type=payload.ioc_type,
            question=payload.question,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/network/interfaces", response_model=list[NetworkInterfaceInfo])
def network_interfaces() -> list[NetworkInterfaceInfo]:
    """List authorized local network interfaces."""
    return [NetworkInterfaceInfo(**i) for i in network_monitor_service.list_interfaces()]


@app.post("/api/network/start", response_model=NetworkStatusResponse)
def network_start(payload: NetworkStartRequest) -> NetworkStatusResponse:
    """Start passive background network monitoring on an authorized interface."""
    try:
        status = network_monitor_service.start(payload.interface)
        return NetworkStatusResponse(**status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.post("/api/network/stop", response_model=NetworkStatusResponse)
def network_stop() -> NetworkStatusResponse:
    """Stop passive background network monitoring cleanly."""
    return NetworkStatusResponse(**network_monitor_service.stop())


@app.get("/api/network/status", response_model=NetworkStatusResponse)
def network_status() -> NetworkStatusResponse:
    """Return current network monitoring status."""
    return NetworkStatusResponse(**network_monitor_service.get_status())


@app.get("/api/network/statistics", response_model=NetworkStatisticsResponse)
def network_statistics() -> NetworkStatisticsResponse:
    """Return thread-safe live network traffic statistics."""
    return NetworkStatisticsResponse(**network_monitor_service.get_statistics())


@app.get("/api/network/events", response_model=list[NetworkEventItem])
def network_events(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[NetworkEventItem]:
    """Return recent rule-based suspicious network indicator events."""
    return [NetworkEventItem(**e) for e in network_monitor_service.get_recent_events(db, limit=limit)]


@app.websocket("/ws/network-monitor")
async def ws_network_monitor(websocket: WebSocket) -> None:
    """Stream live network monitoring status, statistics, and recent events over WebSocket."""
    origin = websocket.headers.get("origin")
    if origin and origin not in settings.cors_origins and not origin.startswith("http://127.0.0.1"):
        await websocket.close(code=1008)
        return

    await websocket.accept()
    try:
        while True:
            db = SessionLocal()
            try:
                events = network_monitor_service.get_recent_events(db, limit=30)
            finally:
                db.close()

            payload = {
                "status": network_monitor_service.get_status(),
                "statistics": network_monitor_service.get_statistics(),
                "events": events,
            }
            await websocket.send_json(
                json_safe(payload)
            )
            await asyncio.sleep(1.0)
    except WebSocketDisconnect:
        return
    except Exception:
        try:
            await websocket.close()
        except Exception:
            pass


def json_safe(obj):
    """Convert datetime objects to ISO strings for WebSocket JSON serialization."""
    if isinstance(obj, dict):
        return {k: json_safe(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [json_safe(v) for v in obj]
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    return obj


@app.get("/api/ids/status", response_model=IDSStatusResponse)
def ids_status(db: Session = Depends(get_db)) -> IDSStatusResponse:
    """Return IDS engine status, rule counts, alert counts, and capability notes."""
    init_ids_rules(db)
    rules = db.scalars(select(IDSRuleConfig)).all()
    total_alerts = db.scalar(select(func.count()).select_from(IDSAlert)) or 0
    open_alerts = (
        db.scalar(
            select(func.count())
            .select_from(IDSAlert)
            .where(IDSAlert.status.in_(["New", "Investigating"]))
        )
        or 0
    )
    return IDSStatusResponse(
        active=True,
        network_monitor_running=network_monitor_service.is_running,
        rules_enabled=sum(1 for r in rules if r.enabled),
        rules_total=len(rules),
        total_alerts=total_alerts,
        open_alerts=open_alerts,
        brute_force_note=BRUTE_FORCE_NOTE,
        syn_flood_note=SYN_FLOOD_NOTE,
    )


@app.get("/api/ids/alerts", response_model=PaginatedIDSAlertsResponse)
def list_ids_alerts(
    severity: Literal["All", "low", "medium", "high", "critical"] = Query(default="All"),
    category: Literal["All", "port_scan", "brute_force", "traffic_flood", "network_behavior"] = Query(default="All"),
    src_ip: Optional[str] = Query(default=None, max_length=64),
    status: Literal["All", "New", "Investigating", "Resolved", "False Positive"] = Query(default="All"),
    date_from: Optional[str] = Query(default=None, max_length=32),
    date_to: Optional[str] = Query(default=None, max_length=32),
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=15, ge=1, le=100),
    db: Session = Depends(get_db),
) -> PaginatedIDSAlertsResponse:
    """Return paginated and filtered IDS alerts."""
    from datetime import datetime as dt_cls

    stmt = select(IDSAlert)
    count_stmt = select(func.count()).select_from(IDSAlert)

    def _where(cond):
        nonlocal stmt, count_stmt
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    if severity != "All":
        _where(IDSAlert.severity == severity)
    if category != "All":
        _where(IDSAlert.category == category)
    if status != "All":
        _where(IDSAlert.status == status)
    if src_ip and src_ip.strip():
        _where(IDSAlert.src_ip.contains(src_ip.strip(), autoescape=True))
    if date_from:
        try:
            d_from = dt_cls.fromisoformat(date_from.strip())
            _where(IDSAlert.timestamp >= d_from)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid date_from format (expected YYYY-MM-DD)") from exc
    if date_to:
        try:
            d_to_str = date_to.strip()
            if len(d_to_str) == 10:
                d_to_str += "T23:59:59"
            d_to = dt_cls.fromisoformat(d_to_str)
            _where(IDSAlert.timestamp <= d_to)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid date_to format (expected YYYY-MM-DD)") from exc

    total = db.scalar(count_stmt) or 0
    offset = (page - 1) * per_page
    rows = db.scalars(
        stmt.order_by(IDSAlert.timestamp.desc(), IDSAlert.id.desc()).offset(offset).limit(per_page)
    ).all()
    total_pages = math.ceil(total / per_page) if total > 0 else 0
    return PaginatedIDSAlertsResponse(
        items=[IDSAlertItem.model_validate(r) for r in rows],
        total=total,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
    )


@app.get("/api/ids/statistics", response_model=IDSStatisticsResponse)
def ids_statistics(db: Session = Depends(get_db)) -> IDSStatisticsResponse:
    """Return aggregated IDS alert counts, suspicious hosts, and detection trends."""
    rows = db.scalars(select(IDSAlert)).all()
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    cat_counts = {"port_scan": 0, "brute_force": 0, "traffic_flood": 0, "network_behavior": 0}
    stat_counts = {"New": 0, "Investigating": 0, "Resolved": 0, "False Positive": 0}
    host_counts: dict[str, int] = {}
    trend_buckets: dict[str, int] = {}

    for r in rows:
        if r.severity in sev_counts:
            sev_counts[r.severity] += 1
        if r.category in cat_counts:
            cat_counts[r.category] += 1
        if r.status in stat_counts:
            stat_counts[r.status] += 1
        if r.src_ip:
            host_counts[r.src_ip] = host_counts.get(r.src_ip, 0) + 1
        bucket = r.timestamp.strftime("%Y-%m-%d %H:00")
        trend_buckets[bucket] = trend_buckets.get(bucket, 0) + 1

    suspicious_hosts = [
        {"ip": ip, "alerts": cnt}
        for ip, cnt in sorted(host_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    ]
    detection_trends = [
        {"bucket": b, "count": trend_buckets[b]}
        for b in sorted(trend_buckets.keys())[-24:]
    ]
    return IDSStatisticsResponse(
        total_alerts=len(rows),
        severity_counts=sev_counts,
        category_counts=cat_counts,
        status_counts=stat_counts,
        suspicious_hosts=suspicious_hosts,
        detection_trends=detection_trends,
    )


@app.get("/api/ids/rules", response_model=list[IDSRuleItem])
def list_ids_rules(db: Session = Depends(get_db)) -> list[IDSRuleItem]:
    """List configurable IDS detection rules."""
    init_ids_rules(db)
    rows = db.scalars(select(IDSRuleConfig).order_by(IDSRuleConfig.category, IDSRuleConfig.rule_name)).all()
    return [IDSRuleItem.model_validate(r) for r in rows]


@app.post("/api/ids/rules", response_model=IDSRuleItem)
def update_ids_rule(payload: IDSRuleUpdateRequest, db: Session = Depends(get_db)) -> IDSRuleItem:
    """Update an existing IDS rule threshold, window, severity, or enabled flag."""
    init_ids_rules(db)
    rule = db.scalar(select(IDSRuleConfig).where(IDSRuleConfig.rule_name == payload.rule_name))
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Unknown IDS rule '{payload.rule_name}'")

    if payload.enabled is not None:
        rule.enabled = payload.enabled
    if payload.threshold is not None:
        rule.threshold = payload.threshold
    if payload.window_seconds is not None:
        rule.window_seconds = payload.window_seconds
    if payload.severity is not None:
        rule.severity = payload.severity

    db.commit()
    db.refresh(rule)
    return IDSRuleItem.model_validate(rule)


@app.patch("/api/ids/alerts/{alert_id}", response_model=IDSAlertItem)
def update_ids_alert(
    alert_id: str,
    payload: IDSAlertUpdateRequest,
    db: Session = Depends(get_db),
) -> IDSAlertItem:
    """Update IDS alert investigation status and analyst notes."""
    alert = db.scalar(select(IDSAlert).where(IDSAlert.alert_id == alert_id))
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found")

    if payload.status is not None:
        alert.status = payload.status
    if payload.analyst_notes is not None:
        alert.analyst_notes = payload.analyst_notes.strip()

    db.commit()
    db.refresh(alert)
    return IDSAlertItem.model_validate(alert)


@app.post("/api/ids/alerts/{alert_id}/explain", response_model=IDSAlertExplainResponse)
async def explain_ids_alert(
    alert_id: str,
    db: Session = Depends(get_db),
) -> IDSAlertExplainResponse:
    """Generate a Gemini explanation for an IDS alert without altering its severity."""
    res = await ids_service.explain_alert(db, alert_id)
    if res is None:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found")
    return res


@app.post("/api/ids/auth-logs", response_model=list[IDSAlertItem])
def ingest_auth_logs(
    payload: IDSAuthLogBatchRequest,
    db: Session = Depends(get_db),
) -> list[IDSAlertItem]:
    """Evaluate authorized SSH/Windows/application auth logs for brute-force attempts."""
    created = ids_service.evaluate_auth_logs(db, [e.model_dump() for e in payload.events])
    return [IDSAlertItem.model_validate(r) for r in created]


def _require_soc_auth(
    request: Request,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> None:
    """Enforce optional SOC_API_KEY header when configured in environment."""
    configured_key = (settings.soc_api_key or "").strip()
    if not configured_key:
        if settings.app_env == "production":
            security_logger.error("Rejected request in production: SOC_API_KEY is not configured")
            raise HTTPException(status_code=503, detail="Service misconfigured: authentication required in production")
        return
    client_ip = request.client.host if request.client else "unknown"
    safe_path = request.url.path.replace("\n", "").replace("\r", "")
    if not x_api_key:
        security_logger.warning("Unauthorized (401) missing X-API-Key from %s on %s", client_ip, safe_path)
        raise HTTPException(status_code=401, detail="Missing X-API-Key header for SOC management")
    if not hmac.compare_digest(x_api_key, configured_key):
        security_logger.warning("Forbidden (403) invalid X-API-Key from %s on %s", client_ip, safe_path)
        raise HTTPException(status_code=403, detail="Invalid X-API-Key header")


@app.get("/api/incidents/statistics", response_model=IncidentStatisticsResponse)
def incident_statistics(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> IncidentStatisticsResponse:
    """Return aggregated incident counts by severity, category, status, and daily trends."""
    rows = db.scalars(select(SecurityIncident)).all()
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    cat_counts: dict[str, int] = {}
    stat_counts = {"Open": 0, "Investigating": 0, "Contained": 0, "Resolved": 0, "Closed": 0}
    trend_buckets: dict[str, int] = {}

    for row in rows:
        sev_counts[row.severity] = sev_counts.get(row.severity, 0) + 1
        cat_counts[row.category] = cat_counts.get(row.category, 0) + 1
        stat_counts[row.status] = stat_counts.get(row.status, 0) + 1
        day_key = row.created_at.strftime("%Y-%m-%d") if row.created_at else "unknown"
        trend_buckets[day_key] = trend_buckets.get(day_key, 0) + 1

    trends = [{"date": k, "count": v} for k, v in sorted(trend_buckets.items())[-14:]]
    open_count = stat_counts["Open"] + stat_counts["Investigating"] + stat_counts["Contained"]
    return IncidentStatisticsResponse(
        total_incidents=len(rows),
        open_count=open_count,
        severity_counts=sev_counts,
        category_counts=cat_counts,
        status_counts=stat_counts,
        trends=trends,
    )


@app.get("/api/incidents", response_model=PaginatedIncidentsResponse)
def list_incidents(
    severity: Literal["All", "low", "medium", "high", "critical"] = Query(default="All"),
    status: Literal["All", "Open", "Investigating", "Contained", "Resolved", "Closed"] = Query(default="All"),
    category: Optional[str] = Query(default=None, max_length=64),
    search: Optional[str] = Query(default=None, max_length=128),
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=15, ge=1, le=100),
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> PaginatedIncidentsResponse:
    """Return paginated, filtered security incidents."""
    stmt = select(SecurityIncident)
    count_stmt = select(func.count()).select_from(SecurityIncident)

    def _where(cond):
        nonlocal stmt, count_stmt
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    if severity != "All":
        _where(SecurityIncident.severity == severity)
    if status != "All":
        _where(SecurityIncident.status == status)
    if category and category.strip() and category.strip() != "All":
        _where(SecurityIncident.category == category.strip())
    if search and search.strip():
        q = search.strip()
        _where(
            SecurityIncident.incident_id.contains(q, autoescape=True)
            | SecurityIncident.title.contains(q, autoescape=True)
            | SecurityIncident.description.contains(q, autoescape=True)
            | SecurityIncident.source_ref.contains(q, autoescape=True)
        )

    total = db.scalar(count_stmt) or 0
    offset = (page - 1) * per_page
    rows = db.scalars(
        stmt.order_by(SecurityIncident.updated_at.desc(), SecurityIncident.id.desc()).offset(offset).limit(per_page)
    ).all()
    total_pages = math.ceil(total / per_page) if total > 0 else 0
    return PaginatedIncidentsResponse(
        items=[IncidentItem.model_validate(r) for r in rows],
        total=total,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
    )


@app.post("/api/incidents", response_model=IncidentDetailResponse, status_code=201)
def create_incident_endpoint(
    payload: IncidentCreateRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> IncidentDetailResponse:
    """Create a security incident manually or linked from an IDS alert / ML inference."""
    try:
        return incident_service.create_incident(db, payload)
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/incidents/{incident_id}", response_model=IncidentDetailResponse)
def get_incident_endpoint(
    incident_id: str,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> IncidentDetailResponse:
    """Return full incident details including notes, evidence, and timeline."""
    detail = incident_service.get_incident_detail(db, incident_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return detail


@app.patch("/api/incidents/{incident_id}", response_model=IncidentDetailResponse)
def update_incident_endpoint(
    incident_id: str,
    payload: IncidentUpdateRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> IncidentDetailResponse:
    """Update incident status, severity, or resolution summary with audit timeline."""
    detail = incident_service.update_incident(db, incident_id, payload)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return detail


@app.post("/api/incidents/{incident_id}/assign", response_model=IncidentDetailResponse)
def assign_incident_endpoint(
    incident_id: str,
    payload: IncidentAssignRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> IncidentDetailResponse:
    """Assign or reassign an incident to an analyst."""
    detail = incident_service.assign_incident(db, incident_id, payload)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return detail


@app.post("/api/incidents/{incident_id}/notes", response_model=IncidentDetailResponse, status_code=201)
def add_incident_note_endpoint(
    incident_id: str,
    payload: IncidentNoteRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> IncidentDetailResponse:
    """Append an analyst investigation note to an incident."""
    detail = incident_service.add_note(db, incident_id, payload)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return detail


@app.post("/api/incidents/{incident_id}/evidence", response_model=IncidentDetailResponse, status_code=201)
def add_incident_evidence_endpoint(
    incident_id: str,
    payload: IncidentEvidenceRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> IncidentDetailResponse:
    """Attach an evidence reference (IDS alert, ML inference, IOC, or log) to an incident."""
    detail = incident_service.add_evidence(db, incident_id, payload)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return detail


@app.get("/api/incidents/{incident_id}/timeline", response_model=list[IncidentTimelineItem])
def get_incident_timeline_endpoint(
    incident_id: str,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> list[IncidentTimelineItem]:
    """Return the chronological investigation timeline for an incident."""
    inc = db.scalar(select(SecurityIncident).where(SecurityIncident.incident_id == incident_id))
    if inc is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    rows = db.scalars(
        select(IncidentTimelineEvent)
        .where(IncidentTimelineEvent.incident_id == incident_id)
        .order_by(IncidentTimelineEvent.timestamp.desc(), IncidentTimelineEvent.id.desc())
    ).all()
    return [IncidentTimelineItem.model_validate(r) for r in rows]


@app.post("/api/incidents/{incident_id}/explain", response_model=IncidentExplainResponse)
async def explain_incident_endpoint(
    incident_id: str,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> IncidentExplainResponse:
    """Generate an advisory Gemini explanation using only recorded incident facts."""
    res = await incident_service.explain_incident(db, incident_id)
    if res is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return res


@app.get("/api/incidents/{incident_id}/report")
def download_incident_report_endpoint(
    incident_id: str,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
):
    """Generate and download a PDF incident report."""
    pdf_bytes = incident_service.generate_pdf_report(db, incident_id)
    if pdf_bytes is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    safe_id = "".join(ch for ch in incident_id if ch.isalnum() or ch in ("-", "_")) or "incident"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{safe_id}_report.pdf"'},
    )


# ── Step 5H: Vulnerability Assessment Endpoints ───────────────────────────


@app.get("/api/vulnerabilities/statistics", response_model=VulnerabilityStatisticsResponse)
def vulnerability_statistics(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> VulnerabilityStatisticsResponse:
    """Return vulnerability severity, status, and top-asset statistics."""
    rows = db.scalars(select(VulnerabilityFinding)).all()
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0, "Unknown": 0}
    stat_counts = {"Open": 0, "In Progress": 0, "Mitigated": 0, "Resolved": 0, "Accepted Risk": 0}
    asset_counts: dict[str, int] = {}

    for r in rows:
        sev_counts[r.severity] = sev_counts.get(r.severity, 0) + 1
        stat_counts[r.status] = stat_counts.get(r.status, 0) + 1
        asset_counts[r.asset_name] = asset_counts.get(r.asset_name, 0) + 1

    top_assets = [
        {"asset_name": k, "count": v}
        for k, v in sorted(asset_counts.items(), key=lambda kv: kv[1], reverse=True)[:8]
    ]
    return VulnerabilityStatisticsResponse(
        total_vulnerabilities=len(rows),
        critical_count=sev_counts["Critical"],
        high_count=sev_counts["High"],
        medium_count=sev_counts["Medium"],
        low_count=sev_counts["Low"],
        none_unknown_count=sev_counts["None"] + sev_counts["Unknown"],
        open_count=stat_counts["Open"] + stat_counts["In Progress"],
        resolved_count=stat_counts["Resolved"] + stat_counts["Mitigated"] + stat_counts["Accepted Risk"],
        severity_counts=sev_counts,
        status_counts=stat_counts,
        top_affected_assets=top_assets,
    )


@app.get("/api/vulnerabilities/assets", response_model=list[AssetItem])
def list_vulnerability_assets(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> list[AssetItem]:
    """List authorized software/host assets registered for vulnerability assessment."""
    rows = db.scalars(select(AssetInventory).order_by(AssetInventory.created_at.desc())).all()
    return [AssetItem.model_validate(r) for r in rows]


@app.post("/api/vulnerabilities/assets", response_model=AssetItem, status_code=201)
def register_vulnerability_asset(
    payload: AssetCreateRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> AssetItem:
    """Register an authorized software or host asset."""
    return vulnerability_service.register_asset(db, payload)


@app.post("/api/vulnerabilities/assets/discover-local", response_model=list[AssetItem])
def discover_local_vulnerability_assets(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> list[AssetItem]:
    """Safely inventory local authorized Python runtime packages (read-only metadata)."""
    return vulnerability_service.discover_local_software(db)


@app.get("/api/vulnerabilities/scans", response_model=list[VulnerabilityScanItem])
def list_vulnerability_scans(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> list[VulnerabilityScanItem]:
    """Return vulnerability scan history."""
    rows = db.scalars(select(VulnerabilityScan).order_by(VulnerabilityScan.started_at.desc()).limit(50)).all()
    return [VulnerabilityScanItem.model_validate(r) for r in rows]


@app.post("/api/vulnerabilities/scans", response_model=VulnerabilityScanItem, status_code=201)
async def run_vulnerability_scan_endpoint(
    payload: VulnerabilityScanRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> VulnerabilityScanItem:
    """Run passive vulnerability assessment on authorized assets or a CVE ID against NIST NVD."""
    return await vulnerability_service.run_vulnerability_scan(db, payload)


@app.get("/api/vulnerabilities/nvd/search", response_model=NVDSearchResponse)
async def search_nvd_endpoint(
    cve_id: Optional[str] = Query(default=None, max_length=32),
    keyword: Optional[str] = Query(default=None, max_length=128),
    results_per_page: int = Query(default=10, ge=1, le=20),
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> NVDSearchResponse:
    """Search official NIST NVD API v2 by CVE ID or software keyword with TTL caching."""
    return await vulnerability_service.search_nvd_cves(
        db, cve_id=cve_id, keyword=keyword, results_per_page=results_per_page
    )


@app.get("/api/vulnerabilities/report")
def download_vulnerability_report_endpoint(
    scan_id: Optional[str] = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
):
    """Generate and download a PDF vulnerability assessment report."""
    pdf_bytes = vulnerability_service.generate_vulnerability_pdf_report(db, scan_id=scan_id)
    fname = f"{scan_id}_vuln_report.pdf" if scan_id else "vulnerability_assessment_report.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.get("/api/vulnerabilities", response_model=PaginatedVulnerabilitiesResponse)
def list_vulnerabilities(
    severity: Literal["All", "Critical", "High", "Medium", "Low", "None", "Unknown"] = Query(default="All"),
    status: Literal["All", "Open", "In Progress", "Mitigated", "Resolved", "Accepted Risk"] = Query(default="All"),
    search: Optional[str] = Query(default=None, max_length=128),
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=15, ge=1, le=100),
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> PaginatedVulnerabilitiesResponse:
    """Return paginated, filtered, prioritized vulnerability findings."""
    stmt = select(VulnerabilityFinding)
    count_stmt = select(func.count()).select_from(VulnerabilityFinding)

    def _where(cond):
        nonlocal stmt, count_stmt
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    if severity != "All":
        _where(VulnerabilityFinding.severity == severity)
    if status != "All":
        _where(VulnerabilityFinding.status == status)
    if search and search.strip():
        q = search.strip()
        _where(
            VulnerabilityFinding.vuln_id.contains(q, autoescape=True)
            | VulnerabilityFinding.cve_id.contains(q, autoescape=True)
            | VulnerabilityFinding.software_name.contains(q, autoescape=True)
            | VulnerabilityFinding.asset_name.contains(q, autoescape=True)
            | VulnerabilityFinding.description.contains(q, autoescape=True)
        )

    total = db.scalar(count_stmt) or 0
    offset = (page - 1) * per_page
    rows = db.scalars(
        stmt.order_by(VulnerabilityFinding.priority_score.desc(), VulnerabilityFinding.created_at.desc())
        .offset(offset)
        .limit(per_page)
    ).all()
    total_pages = math.ceil(total / per_page) if total > 0 else 0
    return PaginatedVulnerabilitiesResponse(
        items=[vulnerability_service._serialize_finding(r) for r in rows],
        total=total,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
    )


@app.get("/api/vulnerabilities/{vuln_id}", response_model=VulnerabilityDetailResponse)
def get_vulnerability_endpoint(
    vuln_id: str,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> VulnerabilityDetailResponse:
    """Return full vulnerability details, CVSS vector, notes, and remediation history."""
    detail = vulnerability_service.get_vulnerability_detail(db, vuln_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Vulnerability {vuln_id} not found")
    return detail


@app.patch("/api/vulnerabilities/{vuln_id}", response_model=VulnerabilityDetailResponse)
def update_vulnerability_endpoint(
    vuln_id: str,
    payload: VulnerabilityUpdateRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> VulnerabilityDetailResponse:
    """Update vulnerability status, assignee, or remediation guidance."""
    detail = vulnerability_service.update_vulnerability(db, vuln_id, payload)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Vulnerability {vuln_id} not found")
    return detail


@app.post("/api/vulnerabilities/{vuln_id}/notes", response_model=VulnerabilityDetailResponse, status_code=201)
def add_vulnerability_note_endpoint(
    vuln_id: str,
    payload: VulnerabilityNoteRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> VulnerabilityDetailResponse:
    """Append an analyst note to a vulnerability finding."""
    detail = vulnerability_service.add_vulnerability_note(db, vuln_id, payload)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Vulnerability {vuln_id} not found")
    return detail


@app.post("/api/vulnerabilities/{vuln_id}/explain", response_model=VulnerabilityExplainResponse)
async def explain_vulnerability_endpoint(
    vuln_id: str,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> VulnerabilityExplainResponse:
    """Generate advisory Gemini remediation guidance for a vulnerability."""
    res = await vulnerability_service.explain_vulnerability(db, vuln_id)
    if res is None:
        raise HTTPException(status_code=404, detail=f"Vulnerability {vuln_id} not found")
    return res


# ── Step 5I: Security Posture & Risk Management Endpoints ─────────────────


@app.get("/api/security-posture/overview", response_model=SecurityPostureOverviewResponse)
def security_posture_overview(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecurityPostureOverviewResponse:
    """Return centralized security posture KPIs, score, distributions, and trends."""
    return security_posture_service.build_overview(db)


@app.get("/api/security-posture/score", response_model=SecurityScoreBreakdown)
def security_posture_score(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecurityScoreBreakdown:
    """Return transparent 0-100 security score breakdown and unavailable module notice."""
    return security_posture_service.build_overview(db).score


@app.get("/api/security-posture/risks", response_model=PaginatedRisksResponse)
def list_security_posture_risks(
    severity: Literal["All", "Critical", "High", "Medium", "Low"] = Query(default="All"),
    module: Optional[str] = Query(default=None, max_length=64),
    status: Literal["All", "Open", "Resolved"] = Query(default="All"),
    search: Optional[str] = Query(default=None, max_length=128),
    sort_by: Literal["risk_score", "severity", "detected_at", "title"] = Query(default="risk_score"),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=15, ge=1, le=100),
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> PaginatedRisksResponse:
    """Return unified, deduplicated, prioritized risk register across Steps 5C-5H."""
    risks, _ = security_posture_service.aggregate_risks(db)
    if severity != "All":
        risks = [r for r in risks if r.severity == severity]
    if module and module.strip() and module.strip() != "All":
        m_q = module.strip().lower()
        risks = [r for r in risks if m_q in r.source_module.lower()]
    if status == "Open":
        risks = [r for r in risks if r.is_open]
    elif status == "Resolved":
        risks = [r for r in risks if not r.is_open]
    if search and search.strip():
        q = search.strip().lower()
        risks = [
            r
            for r in risks
            if q in r.risk_id.lower()
            or q in r.title.lower()
            or q in r.affected_asset.lower()
            or q in r.description.lower()
        ]

    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    reverse = sort_dir == "desc"
    if sort_by == "severity":
        risks.sort(key=lambda r: (sev_rank.get(r.severity, 0), r.risk_score), reverse=reverse)
    elif sort_by == "detected_at":
        risks.sort(key=lambda r: r.detected_at, reverse=reverse)
    elif sort_by == "title":
        risks.sort(key=lambda r: r.title.lower(), reverse=reverse)
    else:
        risks.sort(key=lambda r: (r.risk_score, r.detected_at), reverse=reverse)

    total = len(risks)
    total_pages = math.ceil(total / per_page) if total > 0 else 0
    offset = (page - 1) * per_page
    return PaginatedRisksResponse(
        items=risks[offset : offset + per_page],
        total=total,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
    )


@app.get("/api/security-posture/assets", response_model=list[AssetPostureItem])
def list_security_posture_assets(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> list[AssetPostureItem]:
    """Return asset-level security posture scores and risk levels."""
    return security_posture_service.compute_asset_posture(db)


@app.get("/api/security-posture/recommendations", response_model=list[SecurityRecommendationItem])
def list_security_posture_recommendations(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> list[SecurityRecommendationItem]:
    """Return actionable security recommendations grounded in current telemetry."""
    risks, _ = security_posture_service.aggregate_risks(db)
    asset_posture = security_posture_service.compute_asset_posture(db)
    return security_posture_service.generate_recommendations(risks, asset_posture)


@app.get("/api/security-posture/history", response_model=list[PostureSnapshotItem])
def list_security_posture_history(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> list[PostureSnapshotItem]:
    """Return historical security posture snapshots."""
    rows = db.scalars(
        select(SecurityPostureSnapshot).order_by(SecurityPostureSnapshot.created_at.desc()).limit(60)
    ).all()
    return [PostureSnapshotItem.model_validate(r) for r in rows]


@app.post("/api/security-posture/snapshot", response_model=PostureSnapshotItem, status_code=201)
def create_security_posture_snapshot(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> PostureSnapshotItem:
    """Capture and persist a point-in-time security posture snapshot."""
    return security_posture_service.create_posture_snapshot(db)


@app.post("/api/security-posture/explain", response_model=SecurityPostureExplainResponse)
async def explain_security_posture_endpoint(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecurityPostureExplainResponse:
    """Generate advisory Gemini executive security posture summary."""
    return await security_posture_service.explain_security_posture(db)


@app.get("/api/security-posture/report")
def download_security_posture_report(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
):
    """Generate and download an executive Security Posture PDF report."""
    pdf_bytes = security_posture_service.generate_posture_pdf_report(db)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="security_posture_report.pdf"'},
    )


# ── Step 5J: Automated Security Operations & Alert Management Endpoints ────


@app.get("/api/security-operations/overview", response_model=SecOpsOverviewResponse)
def secops_overview(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecOpsOverviewResponse:
    """Sync alerts across Steps 5C-5I, run correlation, and return SecOps KPIs & charts."""
    return secops_service.build_secops_overview(db)


@app.get("/api/security-operations/alerts", response_model=PaginatedSecOpsAlertsResponse)
def list_secops_alerts(
    severity: Literal["All", "Critical", "High", "Medium", "Low"] = Query(default="All"),
    source_module: Optional[str] = Query(default=None, max_length=64),
    status: Literal["All", "New", "Acknowledged", "Investigating", "Escalated", "Resolved", "False Positive"] = Query(default="All"),
    search: Optional[str] = Query(default=None, max_length=128),
    sort_by: Literal["priority_score", "severity", "detected_at", "title"] = Query(default="priority_score"),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=15, ge=1, le=100),
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> PaginatedSecOpsAlertsResponse:
    """Return paginated, filtered, sorted centralized SecOps alerts."""
    secops_service.sync_and_collect_alerts(db)
    rows = db.scalars(select(SecOpsAlert)).all()
    if severity != "All":
        rows = [r for r in rows if r.severity == severity]
    if source_module and source_module.strip() and source_module.strip() != "All":
        m_q = source_module.strip().lower()
        rows = [r for r in rows if m_q in r.source_module.lower()]
    if status != "All":
        rows = [r for r in rows if r.status == status]
    if search and search.strip():
        q = search.strip().lower()
        rows = [
            r
            for r in rows
            if q in r.alert_id.lower()
            or q in r.title.lower()
            or q in r.affected_asset.lower()
            or (r.related_ip and q in r.related_ip.lower())
            or q in r.description.lower()
        ]

    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    reverse = sort_dir == "desc"
    if sort_by == "severity":
        rows.sort(key=lambda r: (sev_rank.get(r.severity, 0), r.priority_score), reverse=reverse)
    elif sort_by == "detected_at":
        rows.sort(key=lambda r: r.detected_at, reverse=reverse)
    elif sort_by == "title":
        rows.sort(key=lambda r: r.title.lower(), reverse=reverse)
    else:
        rows.sort(key=lambda r: (r.priority_score, r.detected_at), reverse=reverse)

    total = len(rows)
    total_pages = math.ceil(total / per_page) if total > 0 else 0
    offset = (page - 1) * per_page
    return PaginatedSecOpsAlertsResponse(
        items=[SecOpsAlertItem.model_validate(r) for r in rows[offset : offset + per_page]],
        total=total,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
    )


@app.get("/api/security-operations/alerts/{alert_id}", response_model=SecOpsAlertDetailResponse)
def get_secops_alert_endpoint(
    alert_id: str,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecOpsAlertDetailResponse:
    """Return full alert details, notes, history, correlations, and related events."""
    detail = secops_service.get_alert_detail(db, alert_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"SecOps alert {alert_id} not found")
    return detail


@app.patch("/api/security-operations/alerts/{alert_id}", response_model=SecOpsAlertDetailResponse)
def update_secops_alert_endpoint(
    alert_id: str,
    payload: SecOpsAlertUpdateRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecOpsAlertDetailResponse:
    """Update alert lifecycle status or resolution notes."""
    detail = secops_service.update_alert(db, alert_id, payload)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"SecOps alert {alert_id} not found")
    return detail


@app.post("/api/security-operations/alerts/{alert_id}/notes", response_model=SecOpsAlertDetailResponse, status_code=201)
def add_secops_alert_note_endpoint(
    alert_id: str,
    payload: SecOpsAlertNoteRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecOpsAlertDetailResponse:
    """Append an investigation note to a SecOps alert."""
    detail = secops_service.add_alert_note(db, alert_id, payload)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"SecOps alert {alert_id} not found")
    return detail


@app.post("/api/security-operations/alerts/{alert_id}/assign", response_model=SecOpsAlertDetailResponse)
def assign_secops_alert_endpoint(
    alert_id: str,
    payload: SecOpsAlertAssignRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecOpsAlertDetailResponse:
    """Assign a SecOps alert to an analyst."""
    detail = secops_service.assign_alert(db, alert_id, payload)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"SecOps alert {alert_id} not found")
    return detail


@app.post("/api/security-operations/alerts/{alert_id}/escalate", response_model=SecOpsAlertDetailResponse)
def escalate_secops_alert_endpoint(
    alert_id: str,
    payload: SecOpsAlertEscalateRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecOpsAlertDetailResponse:
    """Escalate a SecOps alert into a SecurityIncident."""
    detail = secops_service.escalate_alert(db, alert_id, payload)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"SecOps alert {alert_id} not found")
    return detail


@app.post("/api/security-operations/alerts/{alert_id}/link-incident", response_model=SecOpsAlertDetailResponse)
def link_secops_incident_endpoint(
    alert_id: str,
    payload: SecOpsLinkIncidentRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecOpsAlertDetailResponse:
    """Link a SecOps alert to an existing SecurityIncident."""
    try:
        detail = secops_service.link_incident(db, alert_id, payload)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if detail is None:
        raise HTTPException(status_code=404, detail=f"SecOps alert {alert_id} not found")
    return detail


@app.post("/api/security-operations/alerts/{alert_id}/explain", response_model=SecOpsExplainResponse)
async def explain_secops_alert_endpoint(
    alert_id: str,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecOpsExplainResponse:
    """Generate advisory Gemini AI analysis for a SecOps alert and its correlations."""
    res = await secops_service.explain_alert(db, alert_id)
    if res is None:
        raise HTTPException(status_code=404, detail=f"SecOps alert {alert_id} not found")
    return res


@app.get("/api/security-operations/correlations", response_model=list[SecOpsCorrelationItem])
def list_secops_correlations(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> list[SecOpsCorrelationItem]:
    """Run correlation engine and return correlated alert groups."""
    secops_service.sync_and_collect_alerts(db)
    return secops_service.run_correlation_engine(db)


@app.get("/api/security-operations/notifications", response_model=list[SecOpsNotificationItem])
def list_secops_notifications(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> list[SecOpsNotificationItem]:
    """Return in-app analyst notifications ordered newest first."""
    rows = db.scalars(select(SecOpsNotification).order_by(SecOpsNotification.created_at.desc()).limit(50)).all()
    return [SecOpsNotificationItem.model_validate(r) for r in rows]


@app.patch("/api/security-operations/notifications/{notification_id}", response_model=SecOpsNotificationItem)
def update_secops_notification(
    notification_id: str,
    payload: SecOpsNotificationUpdateRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecOpsNotificationItem:
    """Mark an in-app notification as read or unread."""
    row = db.scalar(select(SecOpsNotification).where(SecOpsNotification.notification_id == notification_id))
    if row is None:
        raise HTTPException(status_code=404, detail=f"Notification {notification_id} not found")
    row.is_read = payload.is_read
    db.commit()
    db.refresh(row)
    return SecOpsNotificationItem.model_validate(row)


@app.get("/api/security-operations/workflows", response_model=list[SecOpsWorkflowRuleItem])
def list_secops_workflows(
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> list[SecOpsWorkflowRuleItem]:
    """List configurable safe automated SecOps workflow rules."""
    secops_service.init_secops_workflows(db)
    rows = db.scalars(select(SecOpsWorkflowRule)).all()
    return [SecOpsWorkflowRuleItem.model_validate(r) for r in rows]


@app.post("/api/security-operations/workflows", response_model=SecOpsWorkflowRuleItem)
def update_secops_workflow(
    payload: SecOpsWorkflowUpdateRequest,
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
) -> SecOpsWorkflowRuleItem:
    """Enable/disable or configure default assignee for a safe SecOps workflow rule."""
    secops_service.init_secops_workflows(db)
    row = db.scalar(select(SecOpsWorkflowRule).where(SecOpsWorkflowRule.rule_id == payload.rule_id))
    if row is None:
        raise HTTPException(status_code=404, detail=f"Workflow rule {payload.rule_id} not found")
    if payload.enabled is not None:
        row.enabled = payload.enabled
    if payload.default_assignee is not None:
        row.default_assignee = payload.default_assignee.strip() or None
    db.commit()
    db.refresh(row)
    return SecOpsWorkflowRuleItem.model_validate(row)


@app.get("/api/security-operations/report")
def download_secops_report(
    severity: Optional[str] = Query(default=None, max_length=16),
    date_from: Optional[str] = Query(default=None, max_length=32),
    date_to: Optional[str] = Query(default=None, max_length=32),
    db: Session = Depends(get_db),
    _: None = Depends(_require_soc_auth),
):
    """Generate and download a filterable SecOps PDF report."""
    try:
        pdf_bytes, report_id = pdf_report_service.generate_secops_enterprise_pdf(
            db, severity=severity, date_from=date_from, date_to=date_to
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid date filter format (expected YYYY-MM-DD)") from exc
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="SentinelX_Security_Operations_Report_{report_id}.pdf"'},
    )


# ── Dynamic User CSV Dataset Endpoints (Isolated per X-Client-Token) ────────


@app.get("/api/datasets/template")
def download_dataset_template():
    """Download a valid sample CSV template matching the SentinelX ML schema."""
    return Response(
        content=dataset_service.SAMPLE_CSV_TEMPLATE,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sentinelx_sample_template.csv"'},
    )


@app.post("/api/datasets/upload", response_model=UploadedDatasetUploadResponse)
async def upload_dynamic_dataset(
    file: UploadFile = File(...),
    x_client_token: str = Header(default="", alias="X-Client-Token"),
    db: Session = Depends(get_db),
) -> UploadedDatasetUploadResponse:
    """Validate, score with existing ML/risk/anomaly models, and store an isolated user CSV dataset."""
    token_hash = dataset_service.hash_client_token(x_client_token)
    raw_bytes = await file.read(dataset_service.MAX_DYNAMIC_CSV_BYTES + 1)
    ds, warnings = dataset_service.process_and_store_dataset(
        db=db,
        ml_service=ml_service,
        token_hash=token_hash,
        filename=file.filename or "",
        raw_bytes=raw_bytes,
    )
    return UploadedDatasetUploadResponse(
        dataset=UploadedDatasetSummary.model_validate(ds),
        warnings=warnings,
    )


@app.get("/api/datasets", response_model=UploadedDatasetListResponse)
def list_user_datasets(
    x_client_token: str = Header(default="", alias="X-Client-Token"),
    db: Session = Depends(get_db),
) -> UploadedDatasetListResponse:
    """List only the datasets belonging to the caller's X-Client-Token."""
    token_hash = dataset_service.hash_client_token(x_client_token)
    rows = dataset_service.list_owned_datasets(db, token_hash)
    return UploadedDatasetListResponse(
        datasets=[UploadedDatasetSummary.model_validate(r) for r in rows]
    )


@app.get("/api/datasets/{dataset_id}/overview")
def get_uploaded_dataset_overview(
    dataset_id: str,
    x_client_token: str = Header(default="", alias="X-Client-Token"),
    db: Session = Depends(get_db),
) -> dict:
    """Return dynamic Overview KPIs & distributions for an owned uploaded dataset."""
    token_hash = dataset_service.hash_client_token(x_client_token)
    ds = dataset_service.get_owned_dataset(db, dataset_id, token_hash)
    return json.loads(ds.overview_json)


@app.get("/api/datasets/{dataset_id}/analytics")
def get_uploaded_dataset_analytics(
    dataset_id: str,
    x_client_token: str = Header(default="", alias="X-Client-Token"),
    db: Session = Depends(get_db),
) -> dict:
    """Return dynamic RiskAnalysis, MLModels, and AnomalyDetection payloads for an owned uploaded dataset."""
    token_hash = dataset_service.hash_client_token(x_client_token)
    ds = dataset_service.get_owned_dataset(db, dataset_id, token_hash)
    return json.loads(ds.analytics_json)


@app.get("/api/datasets/{dataset_id}/sessions", response_model=PaginatedSessionsResponse)
def get_uploaded_dataset_sessions(
    dataset_id: str,
    search: str = Query(default="", max_length=64),
    risk_tier: str = Query(default="All"),
    protocol: str = Query(default="All"),
    attack: str = Query(default="All"),
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=15, ge=1, le=100),
    x_client_token: str = Header(default="", alias="X-Client-Token"),
    db: Session = Depends(get_db),
) -> PaginatedSessionsResponse:
    """Search, filter, and paginate sessions within a specific owned uploaded dataset."""
    token_hash = dataset_service.hash_client_token(x_client_token)
    ds = dataset_service.get_owned_dataset(db, dataset_id, token_hash)

    stmt = select(UploadedDatasetSession).where(UploadedDatasetSession.dataset_id == ds.dataset_id)
    if search.strip():
        stmt = stmt.where(UploadedDatasetSession.session_id.ilike(f"%{search.strip()}%"))
    if risk_tier != "All":
        stmt = stmt.where(UploadedDatasetSession.risk_tier == risk_tier)
    if protocol != "All":
        stmt = stmt.where(UploadedDatasetSession.protocol_type == protocol)
    if attack == "Attack":
        stmt = stmt.where(UploadedDatasetSession.attack_detected == 1)
    elif attack == "Normal":
        stmt = stmt.where(UploadedDatasetSession.attack_detected == 0)

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    total_pages = max(1, math.ceil(total / per_page)) if total else 0
    rows = db.scalars(
        stmt.order_by(UploadedDatasetSession.risk_score.desc(), UploadedDatasetSession.id.asc())
        .offset((page - 1) * per_page)
        .limit(per_page)
    ).all()

    items = [
        SessionRecord(
            session_id=r.session_id,
            network_packet_size=r.network_packet_size,
            protocol_type=r.protocol_type,
            login_attempts=r.login_attempts,
            session_duration=r.session_duration,
            encryption_used=r.encryption_used,
            ip_reputation_score=r.ip_reputation_score,
            failed_logins=r.failed_logins,
            browser_type=r.browser_type,
            unusual_time_access=r.unusual_time_access,
            attack_detected=r.attack_detected,
            risk_score=r.risk_score,
            risk_tier=r.risk_tier,
            iso_anomaly=r.iso_anomaly,
            iso_anomaly_score=r.iso_anomaly_score,
            lof_anomaly=r.lof_anomaly,
            lof_anomaly_score=r.lof_anomaly_score,
            consensus_anomaly=r.consensus_anomaly,
            source="uploaded",
            created_at=ds.created_at,
        )
        for r in rows
    ]
    return PaginatedSessionsResponse(
        items=items,
        total=total,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
        source="uploaded",
    )


@app.delete("/api/datasets/{dataset_id}")
def delete_uploaded_dataset(
    dataset_id: str,
    x_client_token: str = Header(default="", alias="X-Client-Token"),
    db: Session = Depends(get_db),
) -> dict:
    """Delete an owned uploaded dataset and its session rows."""
    token_hash = dataset_service.hash_client_token(x_client_token)
    dataset_service.delete_owned_dataset(db, dataset_id, token_hash)
    return {"status": "deleted", "dataset_id": dataset_id}


@app.get("/api/integrations/status")
async def get_integrations_status(force: bool = Query(default=False)) -> dict:
    """Verify real connectivity for Gemini, VirusTotal, and AbuseIPDB (never exposes keys)."""
    return await integration_health_service.verify_all_integrations(force=force)


@app.get("/api/reports/investigation/pdf")
def download_investigation_pdf(
    dataset_id: str = Query(default="sample", max_length=64),
    x_client_token: str = Header(default="", alias="X-Client-Token"),
    db: Session = Depends(get_db),
):
    """Generate and download a SentinelX Cybersecurity Investigation PDF for sample or uploaded CSV."""
    try:
        pdf_bytes, report_id = pdf_report_service.generate_investigation_pdf(
            db=db,
            dataset_id=dataset_id,
            client_token=x_client_token,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="SentinelX_Investigation_Report_{report_id}.pdf"'},
    )

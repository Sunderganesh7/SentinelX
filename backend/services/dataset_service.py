"""
Dynamic CSV dataset upload, validation, vectorized ML inference, risk scoring,
and per-user isolated analytics generation for SentinelX.
Reuses existing trained models and fitted anomaly detectors from MLService.
"""

import csv
import hashlib
import hmac
import io
import json
import os
import uuid
from typing import Any

import numpy as np
import pandas as pd
from fastapi import HTTPException
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend.models import UploadedDataset, UploadedDatasetSession
from backend.schemas import PredictRequest
from backend.services.ml_service import (
    FEATURE_COLUMNS,
    MLService,
    _ensure_src_on_path,
)

MAX_DYNAMIC_CSV_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_DYNAMIC_CSV_ROWS = 10000

REQUIRED_DYNAMIC_COLUMNS = {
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

ALLOWED_PROTOCOLS = {"TCP", "UDP", "ICMP"}
ALLOWED_ENCRYPTION = {"AES", "DES", "None"}
ALLOWED_BROWSERS = {"Chrome", "Firefox", "Edge", "Safari", "Unknown"}

SAMPLE_CSV_TEMPLATE = (
    "session_id,network_packet_size,protocol_type,login_attempts,session_duration,"
    "encryption_used,ip_reputation_score,failed_logins,browser_type,unusual_time_access,attack_detected\n"
    "SID_DEMO_001,512,TCP,4,420.5,AES,0.22,1,Chrome,0,0\n"
    "SID_DEMO_002,1180,ICMP,9,18.2,None,0.89,6,Unknown,1,1\n"
    "SID_DEMO_003,340,UDP,2,195.0,DES,0.48,0,Edge,0,\n"
)


def hash_client_token(token: str) -> str:
    """Hash per-client isolation token with SHA-256."""
    cleaned = (token or "").strip()
    if len(cleaned) < 16 or len(cleaned) > 128:
        raise HTTPException(status_code=400, detail="Invalid or missing X-Client-Token header")
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def _verify_owner(dataset: UploadedDataset, token_hash: str) -> None:
    if not hmac.compare_digest(dataset.owner_token_hash, token_hash):
        raise HTTPException(status_code=403, detail="Access denied for this dataset")


def _downsample(arr: list[float], n: int = 120) -> list[float]:
    if len(arr) <= n:
        return arr
    idx = np.linspace(0, len(arr) - 1, n, dtype=int)
    return [arr[i] for i in idx]


def _classify_tier(score: float) -> str:
    if score <= 25.0:
        return "Low"
    if score <= 50.0:
        return "Medium"
    if score <= 75.0:
        return "High"
    return "Critical"


def _parse_and_validate_csv(raw_bytes: bytes, filename: str) -> tuple[pd.DataFrame, list[int | None], list[str]]:
    raw_name = (filename or "").strip()
    if ".." in raw_name or "/" in raw_name or "\\" in raw_name or "\x00" in raw_name:
        raise HTTPException(status_code=400, detail="Invalid filename")
    base_name = os.path.basename(raw_name)
    if not base_name.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only .csv files are supported")

    if len(raw_bytes) > MAX_DYNAMIC_CSV_BYTES:
        raise HTTPException(status_code=413, detail="CSV exceeds maximum size of 5 MB")
    if b"\x00" in raw_bytes:
        raise HTTPException(status_code=400, detail="Invalid binary content in CSV")
    if not raw_bytes.strip():
        raise HTTPException(status_code=400, detail="Uploaded CSV file is empty")

    try:
        text_data = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="CSV must be UTF-8 encoded") from exc

    reader = csv.DictReader(io.StringIO(text_data))
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="CSV has no header row")

    clean_fieldnames = [h.strip() if h else "" for h in reader.fieldnames]
    headers = {h for h in clean_fieldnames if h}
    missing = sorted(REQUIRED_DYNAMIC_COLUMNS - headers)
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"Missing required CSV columns: {', '.join(missing)}",
        )

    raw_rows = list(reader)
    if not raw_rows:
        raise HTTPException(status_code=400, detail="CSV contains a header but no data rows")
    if len(raw_rows) > MAX_DYNAMIC_CSV_ROWS:
        raise HTTPException(
            status_code=413,
            detail=f"CSV has {len(raw_rows)} rows; maximum supported is {MAX_DYNAMIC_CSV_ROWS}",
        )

    cleaned_records: list[dict[str, Any]] = []
    actual_labels: list[int | None] = []
    seen_ids: set[str] = set()
    warnings: list[str] = []

    for idx, row in enumerate(raw_rows, start=1):
        if None in row:
            raise HTTPException(status_code=400, detail=f"Row {idx}: malformed CSV row (extra columns)")

        norm = {k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}

        sid = norm.get("session_id") or ""
        if not sid:
            sid = f"SID_UPL_{idx:05d}_{uuid.uuid4().hex[:6].upper()}"
        if sid in seen_ids:
            raise HTTPException(status_code=400, detail=f"Row {idx}: duplicate session_id '{sid}'")
        seen_ids.add(sid)

        enc_raw = norm.get("encryption_used", "")
        enc_val = "None" if enc_raw in ("", "null", "NULL", "NaN", "nan", None) else enc_raw

        try:
            pkt_size = int(float(norm.get("network_packet_size", "")))
            if pkt_size < 1:
                raise ValueError("network_packet_size must be >= 1")
            proto_val = str(norm.get("protocol_type", ""))
            if proto_val not in ALLOWED_PROTOCOLS:
                raise ValueError(f"protocol_type must be one of {sorted(ALLOWED_PROTOCOLS)}")
            login_att = int(float(norm.get("login_attempts", "")))
            if login_att < 1:
                raise ValueError("login_attempts must be >= 1")
            sess_dur = float(norm.get("session_duration", ""))
            if not np.isfinite(sess_dur) or sess_dur <= 0:
                raise ValueError("session_duration must be > 0")
            if enc_val not in ALLOWED_ENCRYPTION:
                raise ValueError(f"encryption_used must be one of {sorted(ALLOWED_ENCRYPTION)}")
            ip_rep = float(norm.get("ip_reputation_score", ""))
            if not np.isfinite(ip_rep) or ip_rep < 0.0 or ip_rep > 1.0:
                raise ValueError("ip_reputation_score must be between 0.0 and 1.0")
            fail_log = int(float(norm.get("failed_logins", "")))
            if fail_log < 0:
                raise ValueError("failed_logins must be >= 0")
            browser_val = str(norm.get("browser_type", ""))
            if browser_val not in ALLOWED_BROWSERS:
                raise ValueError(f"browser_type must be one of {sorted(ALLOWED_BROWSERS)}")
            uta_raw = norm.get("unusual_time_access")
            if uta_raw not in ("0", "1", 0, 1):
                raise ValueError("unusual_time_access must be 0 or 1")
            uta_val = int(uta_raw)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Row {idx} validation error: {exc}") from exc

        gt_raw = norm.get("attack_detected", "")
        gt_val: int | None = None
        if gt_raw not in ("", None):
            if gt_raw in ("0", "1"):
                gt_val = int(gt_raw)
            else:
                raise HTTPException(
                    status_code=400,
                    detail=f"Row {idx}: attack_detected must be 0, 1, or blank (got '{gt_raw}')",
                )
        actual_labels.append(gt_val)

        cleaned_records.append({
            "session_id": sid,
            "network_packet_size": pkt_size,
            "protocol_type": proto_val,
            "login_attempts": login_att,
            "session_duration": sess_dur,
            "encryption_used": enc_val,
            "ip_reputation_score": ip_rep,
            "failed_logins": fail_log,
            "browser_type": browser_val,
            "unusual_time_access": uta_val,
        })

    if any(x is not None for x in actual_labels) and any(x is None for x in actual_labels):
        warnings.append("Some rows lacked attack_detected ground-truth labels; supervised evaluation metrics omitted.")

    return pd.DataFrame(cleaned_records), actual_labels, warnings


def process_and_store_dataset(
    db: Session,
    ml_service: MLService,
    token_hash: str,
    filename: str,
    raw_bytes: bytes,
) -> tuple[UploadedDataset, list[str]]:
    """Validate CSV, run existing ML models + risk + anomaly detection, and persist isolated dataset."""
    df, actual_labels, warnings = _parse_and_validate_csv(raw_bytes, filename)
    n = len(df)
    has_ground_truth = all(x is not None for x in actual_labels)
    y_true = np.array([int(x) for x in actual_labels], dtype=int) if has_ground_truth else None

    # Build exact 12-feature matrix using src/data_pipeline.py (NEVER includes attack_detected)
    _ensure_src_on_path()
    from data_pipeline import clean, engineer_features
    from risk_scorer import WEIGHTS, _ENCRYPTION_SCORE, _PROTOCOL_SCORE

    cleaned_df = clean(df)
    engineered_df = engineer_features(cleaned_df)
    X = engineered_df[FEATURE_COLUMNS].astype(float)

    # Run all 4 persisted classification models (vectorized)
    model_preds: dict[str, np.ndarray] = {}
    model_probs: dict[str, np.ndarray] = {}
    for name, model in ml_service.models.items():
        model_preds[name] = model.predict(X).astype(int)
        model_probs[name] = model.predict_proba(X)[:, 1].astype(float)

    best_name = ml_service.best_model_name if ml_service.best_model_name in model_preds else "XGBoost"
    primary_pred = model_preds[best_name]

    # Fixed-bound composite risk scoring (exact same weights & historical login bounds)
    span = max(ml_service.login_attempts_max - ml_service.login_attempts_min, 1e-9)
    login_norm = ((X["login_attempts"] - ml_service.login_attempts_min) / span).clip(0.0, 1.0)
    enc_s = df["encryption_used"].map(_ENCRYPTION_SCORE).fillna(1.0).astype(float)
    proto_s = df["protocol_type"].map(_PROTOCOL_SCORE).fillna(0.6).astype(float)
    raw_risk = (
        WEIGHTS["ip_risk"] * X["ip_risk_inverted"]
        + WEIGHTS["failed_login_rate"] * X["login_failure_rate"]
        + WEIGHTS["login_attempts_norm"] * login_norm
        + WEIGHTS["unusual_time"] * X["unusual_time_access"]
        + WEIGHTS["encryption_weakness"] * enc_s
        + WEIGHTS["protocol_risk"] * proto_s
    )
    risk_scores = np.round((raw_risk * 100.0).clip(0.0, 100.0), 4)
    risk_tiers = [_classify_tier(float(s)) for s in risk_scores]

    # Reuse fitted StandardScaler + IsolationForest + LOF(novelty=True)
    Xs = ml_service.anomaly_scaler.transform(X.fillna(0.0))
    iso_preds = ml_service.iso_forest.predict(Xs)
    iso_scores = -ml_service.iso_forest.score_samples(Xs)
    iso_flags = iso_preds == -1

    lof_preds = ml_service.lof_novelty.predict(Xs)
    lof_scores = -ml_service.lof_novelty.score_samples(Xs)
    lof_flags = lof_preds == -1
    consensus_flags = iso_flags & lof_flags

    # ── Compute Dynamic Overview + Analytics JSON ─────────────────────────
    attacks_pred = int(primary_pred.sum())
    avg_risk = round(float(np.mean(risk_scores)), 2)
    high_crit_pct = round(sum(1 for t in risk_tiers if t in ("High", "Critical")) / n * 100.0, 2)
    consensus_count = int(consensus_flags.sum())
    unusual_pct = round(float(X["unusual_time_access"].mean()) * 100.0, 2)
    no_enc_pct = round(float((df["encryption_used"] == "None").mean()) * 100.0, 2)

    # Model metrics: ground-truth evaluation if labels exist, otherwise baseline + live predicted summary
    ml_models_dict: dict[str, dict[str, Any]] = {}
    roc_curves: dict[str, dict[str, list[float]]] = {}
    for name in ml_service.models:
        p = model_preds[name]
        prob = model_probs[name]
        pred_atk = int(p.sum())
        pred_rate = round(pred_atk / n * 100.0, 2)
        base_m = dict(ml_service.metrics_summary.get(name, {}))
        entry: dict[str, Any] = {
            **base_m,
            "predicted_attacks": pred_atk,
            "predicted_attack_rate": pred_rate,
            "mean_attack_prob": round(float(np.mean(prob)), 4),
            "is_ground_truth_eval": has_ground_truth,
        }
        if has_ground_truth and y_true is not None and len(np.unique(y_true)) == 2:
            fpr, tpr, _ = roc_curve(y_true, prob)
            roc_curves[name] = {
                "fpr": [round(float(x), 5) for x in _downsample(fpr.tolist(), 120)],
                "tpr": [round(float(x), 5) for x in _downsample(tpr.tolist(), 120)],
            }
            entry.update({
                "roc_auc": round(float(roc_auc_score(y_true, prob)), 4),
                "avg_precision": round(float(average_precision_score(y_true, prob)), 4),
                "accuracy": round(float(accuracy_score(y_true, p)), 4),
                "precision_attack": round(float(precision_score(y_true, p, zero_division=0)), 4),
                "recall_attack": round(float(recall_score(y_true, p, zero_division=0)), 4),
                "f1_attack": round(float(f1_score(y_true, p, zero_division=0)), 4),
            })
        elif has_ground_truth and y_true is not None:
            entry.update({
                "accuracy": round(float(accuracy_score(y_true, p)), 4),
                "precision_attack": round(float(precision_score(y_true, p, zero_division=0)), 4),
                "recall_attack": round(float(recall_score(y_true, p, zero_division=0)), 4),
                "f1_attack": round(float(f1_score(y_true, p, zero_division=0)), 4),
            })
        ml_models_dict[name] = entry

    best_auc = ml_models_dict.get(best_name, {}).get("roc_auc", 0)
    best_f1 = ml_models_dict.get(best_name, {}).get("f1_attack", 0)

    kpis = {
        "totalSessions": n,
        "attackSessions": attacks_pred,
        "normalSessions": n - attacks_pred,
        "attackRatePct": round(attacks_pred / n * 100.0, 2),
        "avgRiskScore": avg_risk,
        "highCriticalPct": high_crit_pct,
        "bestModel": best_name,
        "bestModelAuc": best_auc,
        "bestModelF1": best_f1,
        "consensusAnomalies": consensus_count,
        "unusualTimePct": unusual_pct,
        "noEncryptionPct": no_enc_pct,
        "isPredicted": True,
        "hasGroundTruth": has_ground_truth,
    }

    # Protocol & Encryption stats (using predicted attacks)
    df_work = df.copy()
    df_work["pred_attack"] = primary_pred
    df_work["risk_score"] = risk_scores
    df_work["risk_tier"] = risk_tiers

    proto_stats = []
    for proto_val, grp in df_work.groupby("protocol_type"):
        tot = int(len(grp))
        atk = int(grp["pred_attack"].sum())
        proto_stats.append({
            "protocol": str(proto_val),
            "total": tot,
            "attacks": atk,
            "rate": round(atk / tot * 100.0, 2) if tot else 0.0,
            "attackRate": round(atk / tot * 100.0, 2) if tot else 0.0,
        })

    enc_stats = []
    for enc_val, grp in df_work.groupby("encryption_used"):
        tot = int(len(grp))
        atk = int(grp["pred_attack"].sum())
        enc_stats.append({
            "type": str(enc_val),
            "total": tot,
            "attacks": atk,
            "rate": round(atk / tot * 100.0, 2) if tot else 0.0,
        })

    tier_counts_dict = {t: 0 for t in ("Low", "Medium", "High", "Critical")}
    for t in risk_tiers:
        tier_counts_dict[t] = tier_counts_dict.get(t, 0) + 1

    # Histogram (20 bins 0..100)
    bins = np.linspace(0, 100, 21)
    norm_hist, _ = np.histogram(risk_scores[primary_pred == 0], bins=bins)
    atk_hist, _ = np.histogram(risk_scores[primary_pred == 1], bins=bins)

    overview_payload = {
        "kpis": kpis,
        "overview": {
            "riskTierCounts": tier_counts_dict,
            "protocolStats": proto_stats,
            "encryptionStats": enc_stats,
            "riskHistogram": {
                "bins": [float(b) for b in bins[:-1]],
                "normal": [int(x) for x in norm_hist],
                "attack": [int(x) for x in atk_hist],
            },
        },
    }

    # Risk Analysis payload (scatter capped at 600 points for UI speed + correlation matrix)
    sample_idx = np.linspace(0, n - 1, min(n, 600), dtype=int)
    scatter_normal = [
        [round(float(df_work.iloc[i]["ip_reputation_score"]), 4), round(float(risk_scores[i]), 2)]
        for i in sample_idx
        if primary_pred[i] == 0
    ]
    scatter_attack = [
        [round(float(df_work.iloc[i]["ip_reputation_score"]), 4), round(float(risk_scores[i]), 2)]
        for i in sample_idx
        if primary_pred[i] == 1
    ]

    corr_cols = [
        "network_packet_size",
        "login_attempts",
        "session_duration",
        "ip_reputation_score",
        "failed_logins",
        "unusual_time_access",
        "risk_score",
        "pred_attack",
    ]
    corr_df = df_work[corr_cols].corr().fillna(0.0)
    corr_labels = ["Packet Size", "Login Att", "Duration", "IP Rep", "Failed Log", "Unusual Hr", "Risk Score", "Pred Attack"]
    heat_data = []
    for r_i, col_r in enumerate(corr_cols):
        for c_i, col_c in enumerate(corr_cols):
            heat_data.append([c_i, r_i, round(float(corr_df.loc[col_r, col_c]), 2)])

    fl_stats = []
    for fl_val, grp in df_work.groupby("failed_logins"):
        fl_stats.append({
            "failedLogins": int(fl_val),
            "avgRisk": round(float(grp["risk_score"].mean()), 2),
            "attackRate": round(float(grp["pred_attack"].mean()) * 100.0, 2),
        })
    fl_stats.sort(key=lambda x: x["failedLogins"])

    # Anomaly payload
    iso_only = int((iso_flags & ~lof_flags).sum())
    lof_only = int((~iso_flags & lof_flags).sum())
    neither = int((~iso_flags & ~lof_flags).sum())
    attacks_in_cons = int(primary_pred[consensus_flags].sum()) if consensus_count else 0

    anom_scatter = [
        {
            "isoScore": round(float(iso_scores[i]), 4),
            "lofScore": round(float(lof_scores[i]), 4),
            "riskScore": round(float(risk_scores[i]), 2),
            "attack": int(primary_pred[i]),
            "consensus": bool(consensus_flags[i]),
        }
        for i in sample_idx
    ]

    top_idx = np.argsort(-(iso_scores + lof_scores))[:20]
    top_anomalies = [
        {
            "session_id": str(df.iloc[i]["session_id"]),
            "iso_anomaly_score": round(float(iso_scores[i]), 4),
            "lof_anomaly_score": round(float(lof_scores[i]), 4),
            "consensus_anomaly": bool(consensus_flags[i]),
            "risk_score": round(float(risk_scores[i]), 2),
            "risk_tier": str(risk_tiers[i]),
            "protocol_type": str(df.iloc[i]["protocol_type"]),
            "encryption_used": str(df.iloc[i]["encryption_used"]),
            "attack_detected": int(primary_pred[i]),
        }
        for i in top_idx
    ]

    analytics_payload = {
        "kpis": kpis,
        "riskAnalysis": {
            "scatterData": {"normal": scatter_normal, "attack": scatter_attack},
            "correlationMatrix": {"labels": corr_labels, "data": heat_data},
            "encryptionStats": enc_stats,
            "riskByFailedLogins": fl_stats,
        },
        "mlModels": {
            "models": ml_models_dict,
            "rocCurves": roc_curves,
            "hasGroundTruth": has_ground_truth,
        },
        "anomaly": {
            "summary": {
                "isoAnomalies": int(iso_flags.sum()),
                "lofAnomalies": int(lof_flags.sum()),
                "isoOnly": iso_only,
                "lofOnly": lof_only,
                "consensusAnomalies": consensus_count,
                "neither": neither,
                "attacksInConsensus": attacks_in_cons,
            },
            "anomalyScatter": anom_scatter,
            "topAnomalies": top_anomalies,
        },
    }

    dataset_id = f"ds_{uuid.uuid4().hex[:12]}"
    ds_record = UploadedDataset(
        dataset_id=dataset_id,
        owner_token_hash=token_hash,
        name=os.path.basename(filename),
        file_size_bytes=len(raw_bytes),
        row_count=n,
        predicted_attacks=attacks_pred,
        avg_risk_score=avg_risk,
        consensus_anomalies=consensus_count,
        has_ground_truth=has_ground_truth,
        overview_json=json.dumps(overview_payload),
        analytics_json=json.dumps(analytics_payload),
    )
    db.add(ds_record)

    session_objs = [
        UploadedDatasetSession(
            dataset_id=dataset_id,
            session_id=str(df.iloc[i]["session_id"]),
            network_packet_size=int(df.iloc[i]["network_packet_size"]),
            protocol_type=str(df.iloc[i]["protocol_type"]),
            login_attempts=int(df.iloc[i]["login_attempts"]),
            session_duration=float(df.iloc[i]["session_duration"]),
            encryption_used=str(df.iloc[i]["encryption_used"]),
            ip_reputation_score=float(df.iloc[i]["ip_reputation_score"]),
            failed_logins=int(df.iloc[i]["failed_logins"]),
            browser_type=str(df.iloc[i]["browser_type"]),
            unusual_time_access=int(df.iloc[i]["unusual_time_access"]),
            attack_detected=int(primary_pred[i]),
            actual_attack=int(actual_labels[i]) if actual_labels[i] is not None else None,
            risk_score=float(risk_scores[i]),
            risk_tier=str(risk_tiers[i]),
            iso_anomaly=bool(iso_flags[i]),
            iso_anomaly_score=round(float(iso_scores[i]), 6),
            lof_anomaly=bool(lof_flags[i]),
            lof_anomaly_score=round(float(lof_scores[i]), 6),
            consensus_anomaly=bool(consensus_flags[i]),
        )
        for i in range(n)
    ]
    db.bulk_save_objects(session_objs)
    db.commit()
    db.refresh(ds_record)
    return ds_record, warnings


def get_owned_dataset(db: Session, dataset_id: str, token_hash: str) -> UploadedDataset:
    ds = db.scalar(select(UploadedDataset).where(UploadedDataset.dataset_id == dataset_id))
    if not ds:
        raise HTTPException(status_code=404, detail="Dataset not found")
    _verify_owner(ds, token_hash)
    return ds


def list_owned_datasets(db: Session, token_hash: str) -> list[UploadedDataset]:
    return list(
        db.scalars(
            select(UploadedDataset)
            .where(UploadedDataset.owner_token_hash == token_hash)
            .order_by(UploadedDataset.created_at.desc(), UploadedDataset.id.desc())
        ).all()
    )


def delete_owned_dataset(db: Session, dataset_id: str, token_hash: str) -> None:
    ds = get_owned_dataset(db, dataset_id, token_hash)
    db.execute(delete(UploadedDatasetSession).where(UploadedDatasetSession.dataset_id == ds.dataset_id))
    db.delete(ds)
    db.commit()

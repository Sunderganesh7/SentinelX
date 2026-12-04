"""Idempotent seeder for historical sessions from the CSV dataset."""

import sys
from pathlib import Path

import pandas as pd
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.config import ROOT_DIR
from backend.models import HistoricalSession


def _ensure_src_on_path() -> None:
    src_dir = str(ROOT_DIR / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)


def seed_historical_sessions(db: Session) -> int:
    """
    Seed the historical_sessions table from Data/cybersecurity_intrusion_data.csv.
    Reuses src/data_pipeline.py and src/risk_scorer.py without modifying them.
    Returns the number of inserted rows (0 if already seeded).
    """
    existing = db.scalar(select(func.count()).select_from(HistoricalSession)) or 0
    if existing > 0:
        return 0

    _ensure_src_on_path()
    from data_pipeline import clean, load_raw
    from risk_scorer import add_risk_columns

    raw = load_raw()
    cleaned = clean(raw)
    scored = add_risk_columns(cleaned).reset_index(drop=True)

    anomaly_path = ROOT_DIR / "reports" / "anomaly_results.parquet"
    if anomaly_path.exists():
        anom_df = pd.read_parquet(anomaly_path).reset_index(drop=True)
        merged = scored.join(anom_df)
    else:
        merged = scored.copy()
        merged["iso_anomaly"] = False
        merged["iso_anomaly_score"] = 0.0
        merged["lof_anomaly"] = False
        merged["lof_anomaly_score"] = 0.0
        merged["consensus_anomaly"] = False

    records = [
        HistoricalSession(
            session_id=str(row.session_id),
            network_packet_size=int(row.network_packet_size),
            protocol_type=str(row.protocol_type),
            login_attempts=int(row.login_attempts),
            session_duration=float(row.session_duration),
            encryption_used=str(row.encryption_used),
            ip_reputation_score=float(row.ip_reputation_score),
            failed_logins=int(row.failed_logins),
            browser_type=str(row.browser_type),
            unusual_time_access=int(row.unusual_time_access),
            attack_detected=int(row.attack_detected),
            risk_score=round(float(row.risk_score), 4),
            risk_tier=str(row.risk_tier),
            iso_anomaly=bool(row.iso_anomaly),
            iso_anomaly_score=round(float(row.iso_anomaly_score), 6),
            lof_anomaly=bool(row.lof_anomaly),
            lof_anomaly_score=round(float(row.lof_anomaly_score), 6),
            consensus_anomaly=bool(row.consensus_anomaly),
            source="historical",
        )
        for row in merged.itertuples(index=False)
    ]

    db.add_all(records)
    db.commit()
    return len(records)

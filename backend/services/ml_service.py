"""
ML inference, fixed-bound risk scoring, and anomaly detection service.
Loads existing trained models from /models without retraining or modifying them.
"""

import json
import sys
import time
import uuid
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

from backend.config import ROOT_DIR

FEATURE_COLUMNS = [
    "network_packet_size",
    "login_attempts",
    "session_duration",
    "ip_reputation_score",
    "failed_logins",
    "unusual_time_access",
    "protocol_risk",
    "encryption_risk",
    "browser_risk",
    "login_failure_rate",
    "packets_per_second",
    "ip_risk_inverted",
]

MODEL_FILES = {
    "RandomForest": "randomforest_model.pkl",
    "XGBoost": "xgboost_model.pkl",
    "LogisticRegression": "logisticregression_model.pkl",
    "Ensemble": "ensemble_model.pkl",
}


def _ensure_src_on_path() -> None:
    src_dir = str(ROOT_DIR / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)


class MLService:
    """Holds loaded classification models, scalers, anomaly detectors, and dataset bounds."""

    def __init__(self, models_dir: Path | None = None) -> None:
        self.models_dir = models_dir or (ROOT_DIR / "models")
        self.models: dict[str, object] = {}
        self.metrics_summary: dict = {}
        self.best_model_name: str = "XGBoost"
        self.login_attempts_min: float = 1.0
        self.login_attempts_max: float = 13.0
        self.anomaly_scaler: StandardScaler | None = None
        self.iso_forest: IsolationForest | None = None
        self.lof_novelty: LocalOutlierFactor | None = None
        self._loaded: bool = False

    def load(self) -> None:
        """Load saved .pkl models, verify feature names, and fit anomaly detectors on historical X."""
        if self._loaded:
            return

        _ensure_src_on_path()
        from data_pipeline import load_pipeline

        for name, filename in MODEL_FILES.items():
            path = self.models_dir / filename
            if not path.exists():
                raise FileNotFoundError(f"Required model artifact missing: {path}")
            model = joblib.load(path)
            model_features = list(getattr(model, "feature_names_in_", []))
            if model_features != FEATURE_COLUMNS:
                raise ValueError(
                    f"Feature mismatch for {name}: expected {FEATURE_COLUMNS}, got {model_features}"
                )
            self.models[name] = model

        best_path = self.models_dir / "best_model.txt"
        if best_path.exists():
            self.best_model_name = best_path.read_text(encoding="utf-8").strip()

        metrics_path = self.models_dir / "metrics_summary.json"
        if metrics_path.exists():
            self.metrics_summary = json.loads(metrics_path.read_text(encoding="utf-8"))

        # Load historical dataset for fixed normalization bounds and anomaly detector fitting
        _, cleaned, _, X, _ = load_pipeline()
        if list(X.columns) != FEATURE_COLUMNS:
            raise ValueError(f"Pipeline X columns mismatch: {list(X.columns)}")

        self.login_attempts_min = float(cleaned["login_attempts"].min())
        self.login_attempts_max = float(cleaned["login_attempts"].max())

        # Fit StandardScaler + IsolationForest with original parameters (contamination=0.10, random_state=42)
        Xn = X.select_dtypes(include=[np.number]).fillna(0)
        self.anomaly_scaler = StandardScaler()
        Xs = self.anomaly_scaler.fit_transform(Xn)

        self.iso_forest = IsolationForest(
            n_estimators=200,
            contamination=0.10,
            random_state=42,
            n_jobs=-1,
        )
        self.iso_forest.fit(Xs)

        # Fit a separate novelty=True LOF on the same scaled historical space for unseen session scoring.
        # Note: src/anomaly_detection.py uses LOF(novelty=False) for transductive batch analysis and is untouched.
        self.lof_novelty = LocalOutlierFactor(
            n_neighbors=20,
            contamination=0.10,
            novelty=True,
            n_jobs=-1,
        )
        self.lof_novelty.fit(Xs)

        self._loaded = True

    def build_feature_row(self, payload: dict) -> pd.DataFrame:
        """
        Transform a single session dict into the exact 12-feature DataFrame
        expected by the trained models, reusing src/data_pipeline.py logic.
        """
        _ensure_src_on_path()
        from data_pipeline import clean, engineer_features

        df = pd.DataFrame([{
            "session_id": payload.get("session_id") or "LIVE",
            "network_packet_size": int(payload["network_packet_size"]),
            "protocol_type": str(payload["protocol_type"]),
            "login_attempts": int(payload["login_attempts"]),
            "session_duration": float(payload["session_duration"]),
            "encryption_used": str(payload["encryption_used"]),
            "ip_reputation_score": float(payload["ip_reputation_score"]),
            "failed_logins": int(payload["failed_logins"]),
            "browser_type": str(payload["browser_type"]),
            "unusual_time_access": int(payload["unusual_time_access"]),
        }])
        cleaned = clean(df)
        engineered = engineer_features(cleaned)
        return engineered[FEATURE_COLUMNS].astype(float)

    def compute_fixed_risk_score(self, payload: dict) -> tuple[float, str, list[dict]]:
        """
        Compute 0-100 composite risk score using src/risk_scorer.py weights
        and fixed login_attempts min/max bounds from the training dataset.
        Returns (score_100, tier, factor_breakdown).
        """
        _ensure_src_on_path()
        from risk_scorer import WEIGHTS, _ENCRYPTION_SCORE, _PROTOCOL_SCORE, classify_risk

        enc = _ENCRYPTION_SCORE.get(payload["encryption_used"], 1.0)
        proto = _PROTOCOL_SCORE.get(payload["protocol_type"], 0.6)
        failed_rate = float(np.clip(payload["failed_logins"] / max(payload["login_attempts"], 1), 0.0, 1.0))

        span = self.login_attempts_max - self.login_attempts_min
        if span <= 0:
            login_norm = 0.0
        else:
            login_norm = (payload["login_attempts"] - self.login_attempts_min) / span
            login_norm = float(np.clip(login_norm, 0.0, 1.0))

        ip_risk = float(np.clip(1.0 - float(payload["ip_reputation_score"]), 0.0, 1.0))
        unusual = float(int(payload["unusual_time_access"]))

        signals = [
            ("ip_risk", "IP Reputation Risk", WEIGHTS["ip_risk"], ip_risk),
            ("failed_login_rate", "Failed Login Rate", WEIGHTS["failed_login_rate"], failed_rate),
            ("login_attempts_norm", "Login Attempts (Norm)", WEIGHTS["login_attempts_norm"], login_norm),
            ("unusual_time", "Unusual Time Access", WEIGHTS["unusual_time"], unusual),
            ("encryption_weakness", "Encryption Weakness", WEIGHTS["encryption_weakness"], enc),
            ("protocol_risk", "Protocol Risk", WEIGHTS["protocol_risk"], proto),
        ]

        raw_score = sum(weight * norm_val for _, _, weight, norm_val in signals)
        score_100 = float(np.clip(raw_score * 100.0, 0.0, 100.0))
        tier = str(classify_risk(pd.Series([score_100])).iloc[0])

        factors = [
            {
                "key": key,
                "label": label,
                "weight_pct": round(weight * 100.0, 1),
                "normalized_value": round(float(norm_val), 4),
                "contribution_points": round(float(weight * norm_val * 100.0), 2),
            }
            for key, label, weight, norm_val in signals
        ]
        return round(score_100, 4), tier, factors

    def detect_anomalies(self, X_row: pd.DataFrame) -> dict:
        """Score a single 12-feature row using fitted StandardScaler + IsolationForest + novelty LOF."""
        if self.anomaly_scaler is None or self.iso_forest is None or self.lof_novelty is None:
            return {
                "iso_anomaly": False,
                "iso_anomaly_score": 0.0,
                "lof_novelty_anomaly": False,
                "lof_novelty_score": 0.0,
                "consensus_anomaly": False,
                "available": False,
                "error": "Anomaly detection models are not available",
            }

        try:
            Xs = self.anomaly_scaler.transform(X_row.fillna(0))

            iso_pred = int(self.iso_forest.predict(Xs)[0])  # -1 = anomaly, 1 = normal
            iso_score = float(-self.iso_forest.score_samples(Xs)[0])
            iso_flag = iso_pred == -1

            lof_pred = int(self.lof_novelty.predict(Xs)[0])  # -1 = anomaly, 1 = normal
            lof_score = float(-self.lof_novelty.score_samples(Xs)[0])
            lof_flag = lof_pred == -1

            return {
                "iso_anomaly": iso_flag,
                "iso_anomaly_score": round(iso_score, 6),
                "lof_novelty_anomaly": lof_flag,
                "lof_novelty_score": round(lof_score, 6),
                "consensus_anomaly": iso_flag and lof_flag,
                "available": True,
                "error": None,
            }
        except Exception:
            return {
                "iso_anomaly": False,
                "iso_anomaly_score": 0.0,
                "lof_novelty_anomaly": False,
                "lof_novelty_score": 0.0,
                "consensus_anomaly": False,
                "available": False,
                "error": "Anomaly scoring failed on input features",
            }

    def predict(self, payload: dict) -> dict:
        """Run all 4 ML classifiers, fixed-bound risk scoring, and anomaly detection."""
        if not self._loaded:
            raise RuntimeError("MLService is not loaded")

        t0 = time.perf_counter()
        session_id = payload.get("session_id") or f"LIVE_{uuid.uuid4().hex[:8].upper()}"
        X_row = self.build_feature_row(payload)

        predictions = {}
        for name, model in self.models.items():
            try:
                pred = int(model.predict(X_row)[0])
                prob = float(np.clip(model.predict_proba(X_row)[0][1], 0.0, 1.0))
                predictions[name] = {
                    "prediction": 1 if pred == 1 else 0,
                    "label": "Attack" if pred == 1 else "Normal",
                    "probability": round(prob, 6),
                }
            except Exception:
                continue

        if not predictions:
            raise RuntimeError("No ML models produced a valid prediction")

        risk_score, risk_tier, risk_factors = self.compute_fixed_risk_score(payload)
        anomaly = self.detect_anomalies(X_row)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        attack_votes = sum(1 for m in predictions.values() if m["prediction"] == 1)
        total_models = len(predictions)
        normal_votes = total_models - attack_votes
        if attack_votes == total_models:
            consensus_status = "unanimous_attack"
            consensus_summary = f"Unanimous Attack ({attack_votes}/{total_models} models)"
        elif normal_votes == total_models:
            consensus_status = "unanimous_normal"
            consensus_summary = f"Unanimous Normal ({normal_votes}/{total_models} models)"
        else:
            consensus_status = "split_disagreement"
            consensus_summary = (
                f"Model Disagreement ({attack_votes}/{total_models} Attack, "
                f"{normal_votes}/{total_models} Normal)"
            )

        active_best = self.best_model_name if self.best_model_name in predictions else next(iter(predictions))
        best_metrics = self.metrics_summary.get(active_best, {})

        return {
            "session_id": session_id,
            "predictions": predictions,
            "best_model": {
                "name": active_best,
                "prediction": predictions[active_best]["prediction"],
                "label": predictions[active_best]["label"],
                "probability": predictions[active_best]["probability"],
                "test_roc_auc": best_metrics.get("roc_auc"),
                "test_f1_attack": best_metrics.get("f1_attack"),
            },
            "model_consensus": {
                "attack_votes": attack_votes,
                "normal_votes": normal_votes,
                "total_models": total_models,
                "status": consensus_status,
                "summary": consensus_summary,
            },
            "risk": {
                "risk_score": risk_score,
                "risk_tier": risk_tier,
                "login_attempts_bounds": {
                    "min": self.login_attempts_min,
                    "max": self.login_attempts_max,
                },
                "factors": risk_factors,
            },
            "anomaly": anomaly,
            "latency_ms": latency_ms,
        }


ml_service = MLService()

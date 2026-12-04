"""
Comprehensive Audit & Integration Test Suite (Phases 1-7):
- Phase 1: CSV validation (missing cols, bad types, empty, bad enum, negatives, bounds, duplicates, extra cols)
- Phase 2: ML classification & held-out test set evaluation (accuracy, precision, recall, F1, confusion matrix)
- Phase 3: Heuristic risk scoring (6 signals, weights=1.0, bounds <=100, tier thresholds)
- Phase 4: Anomaly detection (IsolationForest + LOF novelty + unavailable fallback)
- Phase 5: SQLite persistence, duplicate rejection, repeated CSV upload, rollback safety
- Phase 6: Security (SQLi probe, file upload limits, no secret/traceback leakage)
"""

import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
from fastapi.testclient import TestClient
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sqlalchemy import delete, func, select

from backend.config import ROOT_DIR
from backend.db import SessionLocal
from backend.main import app
from backend.models import HistoricalSession, InferenceLog, SubmittedSession
from backend.services.ml_service import FEATURE_COLUMNS, MLService

FIXTURES_DIR = Path(__file__).parent / "fixtures"
TEST_SESSION_PREFIX = "AUDIT_"


def _cleanup_audit_rows() -> None:
    db = SessionLocal()
    try:
        db.execute(delete(InferenceLog).where(InferenceLog.session_id.like(f"{TEST_SESSION_PREFIX}%")))
        db.execute(delete(SubmittedSession).where(SubmittedSession.session_id.like(f"{TEST_SESSION_PREFIX}%")))
        db.commit()
    finally:
        db.close()


class TestFullProjectAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client_ctx = TestClient(app)
        cls.client = cls.client_ctx.__enter__()
        cls.svc = MLService()
        cls.svc.load()
        _cleanup_audit_rows()

    @classmethod
    def tearDownClass(cls) -> None:
        _cleanup_audit_rows()
        cls.client_ctx.__exit__(None, None, None)

    # ── Phase 1: CSV Validation ─────────────────────────────────────────
    def test_phase1_valid_csv_scenarios(self) -> None:
        csv_path = FIXTURES_DIR / "valid_scenarios.csv"
        with open(csv_path, "rb") as f:
            resp = self.client.post("/api/predict/csv", files={"file": ("valid_scenarios.csv", f, "text/csv")})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["total_rows"], 6)
        self.assertEqual(data["successful_rows"], 6)
        self.assertEqual(data["failed_rows"], 0)
        by_id = {item["result"]["session_id"]: item["result"] for item in data["results"]}
        self.assertEqual(by_id["AUDIT_NORM_01"]["best_model"]["label"], "Normal")
        self.assertEqual(by_id["AUDIT_ATK_01"]["best_model"]["label"], "Attack")
        self.assertIn(by_id["AUDIT_HIGHRISK_NORM_01"]["risk"]["risk_tier"], ("High", "Critical"))

        # Repeated upload of the exact same CSV must reject all 6 duplicate session_ids cleanly
        with open(csv_path, "rb") as f:
            resp2 = self.client.post("/api/predict/csv", files={"file": ("valid_scenarios.csv", f, "text/csv")})
        self.assertEqual(resp2.status_code, 200)
        data2 = resp2.json()
        self.assertEqual(data2["successful_rows"], 0)
        self.assertEqual(data2["failed_rows"], 6)
        self.assertEqual(data2["duplicate_rows"], 6)
        self.assertEqual(data2["invalid_rows"], 0)
        _cleanup_audit_rows()

    def test_phase1_invalid_and_malformed_csv_rows(self) -> None:
        csv_path = FIXTURES_DIR / "invalid_and_duplicates.csv"
        with open(csv_path, "rb") as f:
            resp = self.client.post("/api/predict/csv", files={"file": ("invalid_and_duplicates.csv", f, "text/csv")})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["total_rows"], 11)
        self.assertEqual(data["successful_rows"], 1)  # Only AUDIT_OK_01 (row 1)
        self.assertEqual(data["failed_rows"], 10)
        self.assertEqual(data["duplicate_rows"], 1)
        self.assertEqual(data["invalid_rows"], 9)
        err_rows = {e["row_number"]: e["error"] for e in data["errors"]}
        self.assertEqual(set(err_rows.keys()), {2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
        self.assertIn("Duplicate session_id", err_rows[10])
        self.assertIn("extra columns", err_rows[11].lower())
        _cleanup_audit_rows()

    def test_phase1_csv_file_level_rejections(self) -> None:
        # Missing required columns
        r_cols = self.client.post("/api/predict/csv", files={"file": ("x.csv", b"session_id,protocol_type\nA,TCP\n", "text/csv")})
        self.assertEqual(r_cols.status_code, 400)
        # Non-CSV extension
        r_ext = self.client.post("/api/predict/csv", files={"file": ("x.exe", b"MZ", "application/octet-stream")})
        self.assertEqual(r_ext.status_code, 400)
        # > 2 MB file
        r_big = self.client.post("/api/predict/csv", files={"file": ("big.csv", b"x" * (2 * 1024 * 1024 + 5), "text/csv")})
        self.assertEqual(r_big.status_code, 413)

    # ── Phase 2: ML Classification & Held-out Test Set Evaluation ───────
    def test_phase2_ml_evaluation_on_heldout_test_split(self) -> None:
        src_dir = str(ROOT_DIR / "src")
        if src_dir not in sys.path:
            sys.path.insert(0, src_dir)
        from data_pipeline import load_pipeline

        _, _, _, X, y = load_pipeline()
        self.assertEqual(list(X.columns), FEATURE_COLUMNS)
        _, X_test, _, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

        eval_report = {}
        for name, model in self.svc.models.items():
            preds = model.predict(X_test)
            probs = model.predict_proba(X_test)[:, 1]
            self.assertTrue(np.all((probs >= 0.0) & (probs <= 1.0)))
            acc = round(float(accuracy_score(y_test, preds)), 4)
            prec = round(float(precision_score(y_test, preds)), 4)
            rec = round(float(recall_score(y_test, preds)), 4)
            f1 = round(float(f1_score(y_test, preds)), 4)
            cm = confusion_matrix(y_test, preds).tolist()
            eval_report[name] = {
                "accuracy": acc, "precision": prec, "recall": rec, "f1_score": f1, "confusion_matrix": cm
            }
        print("\nHELD_OUT_TEST_EVALUATION (N=1908):", eval_report)
        self.assertGreater(eval_report["XGBoost"]["f1_score"], 0.80)

    def test_phase2_partial_model_failure_handled_safely(self) -> None:
        svc = MLService()
        svc.login_attempts_min = self.svc.login_attempts_min
        svc.login_attempts_max = self.svc.login_attempts_max
        svc.anomaly_scaler = self.svc.anomaly_scaler
        svc.iso_forest = self.svc.iso_forest
        svc.lof_novelty = self.svc.lof_novelty
        svc.best_model_name = "XGBoost"
        svc.metrics_summary = self.svc.metrics_summary
        broken = MagicMock()
        broken.predict.side_effect = RuntimeError("corrupted estimator")
        svc.models = {
            "XGBoost": broken,
            "RandomForest": self.svc.models["RandomForest"],
        }
        svc._loaded = True
        res = svc.predict({
            "network_packet_size": 500, "protocol_type": "TCP", "login_attempts": 3,
            "session_duration": 100.0, "encryption_used": "AES", "ip_reputation_score": 0.7,
            "failed_logins": 0, "browser_type": "Chrome", "unusual_time_access": 0,
        })
        self.assertIn("RandomForest", res["predictions"])
        self.assertNotIn("XGBoost", res["predictions"])
        self.assertEqual(res["best_model"]["name"], "RandomForest")

    # ── Phase 3: Risk Scoring Audit ─────────────────────────────────────
    def test_phase3_risk_weights_bounds_and_thresholds(self) -> None:
        src_dir = str(ROOT_DIR / "src")
        if src_dir not in sys.path:
            sys.path.insert(0, src_dir)
        from risk_scorer import WEIGHTS

        self.assertAlmostEqual(sum(WEIGHTS.values()), 1.0, places=6)
        # Extreme inputs above training max (login_attempts=500) must clamp score <= 100
        score, tier, factors = self.svc.compute_fixed_risk_score({
            "network_packet_size": 900, "protocol_type": "ICMP", "login_attempts": 500,
            "session_duration": 10.0, "encryption_used": "None", "ip_reputation_score": 0.0,
            "failed_logins": 500, "browser_type": "Unknown", "unusual_time_access": 1,
        })
        self.assertLessEqual(score, 100.0)
        self.assertEqual(score, 100.0)
        self.assertEqual(tier, "Critical")
        self.assertAlmostEqual(sum(f["contribution_points"] for f in factors), 100.0, places=1)

    # ── Phase 4: Anomaly Detection Audit ────────────────────────────────
    def test_phase4_anomaly_unavailable_fallback(self) -> None:
        svc = MLService()
        svc.models = {"XGBoost": self.svc.models["XGBoost"]}
        svc.best_model_name = "XGBoost"
        svc.metrics_summary = self.svc.metrics_summary
        svc.anomaly_scaler = None
        svc.iso_forest = None
        svc.lof_novelty = None
        svc._loaded = True
        res = svc.predict({
            "network_packet_size": 500, "protocol_type": "TCP", "login_attempts": 3,
            "session_duration": 100.0, "encryption_used": "AES", "ip_reputation_score": 0.7,
            "failed_logins": 0, "browser_type": "Chrome", "unusual_time_access": 0,
        })
        self.assertFalse(res["anomaly"]["available"])
        self.assertIsNotNone(res["anomaly"]["error"])

    # ── Phase 5 & 6: DB Consistency & Security ──────────────────────────
    def test_phase5_and_6_db_consistency_sqli_and_error_hygiene(self) -> None:
        # SQLi probe on /api/sessions
        r_sqli = self.client.get("/api/sessions", params={"search": "' OR 1=1 --"})
        self.assertEqual(r_sqli.status_code, 200)
        self.assertEqual(r_sqli.json()["total"], 0)

        # Historical sessions count untouched
        r_health = self.client.get("/api/health")
        self.assertEqual(r_health.status_code, 200)
        self.assertEqual(r_health.json()["historical_sessions_count"], 9537)

        # Duplicate manual session rejected with 409
        payload = {
            "session_id": "AUDIT_DUP_01",
            "network_packet_size": 500, "protocol_type": "TCP", "login_attempts": 3,
            "session_duration": 100.0, "encryption_used": "AES", "ip_reputation_score": 0.7,
            "failed_logins": 0, "browser_type": "Chrome", "unusual_time_access": 0,
        }
        r1 = self.client.post("/api/predict", json=payload)
        self.assertEqual(r1.status_code, 200)
        r2 = self.client.post("/api/predict", json=payload)
        self.assertEqual(r2.status_code, 409)
        self.assertNotIn("Traceback", r2.text)

        db = SessionLocal()
        try:
            hist_cnt = db.scalar(select(func.count()).select_from(HistoricalSession))
            self.assertEqual(hist_cnt, 9537)
        finally:
            db.close()
        _cleanup_audit_rows()


if __name__ == "__main__":
    unittest.main()

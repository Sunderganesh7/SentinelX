"""Unit and consistency tests for ML predictions, risk scoring, and anomaly detection."""

import unittest
from unittest.mock import MagicMock

import numpy as np

from backend.services.ml_service import MLService


def _mock_classifier(pred: int, prob_attack: float) -> MagicMock:
    m = MagicMock()
    m.predict.return_value = np.array([pred])
    m.predict_proba.return_value = np.array([[1.0 - prob_attack, prob_attack]])
    return m


class TestMLAndRiskConsistency(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.svc = MLService()
        cls.svc.load()

    def test_risk_scoring_low_vs_high_bounds(self) -> None:
        """Verify fixed-bound risk scoring matches documented 6-signal weights."""
        low_payload = {
            "network_packet_size": 512,
            "protocol_type": "TCP",
            "login_attempts": 3,
            "session_duration": 240.0,
            "encryption_used": "AES",
            "ip_reputation_score": 0.75,
            "failed_logins": 0,
            "browser_type": "Chrome",
            "unusual_time_access": 0,
        }
        score, tier, factors = self.svc.compute_fixed_risk_score(low_payload)
        # 0.25*(0.25) + 0.20*(0) + 0.15*(2/12) + 0.15*(0) + 0.15*(0) + 0.10*(0.2) = 0.1075 -> 10.75
        self.assertAlmostEqual(score, 10.75, places=2)
        self.assertEqual(tier, "Low")
        self.assertAlmostEqual(sum(f["contribution_points"] for f in factors), score, places=1)

        high_payload = {
            "network_packet_size": 950,
            "protocol_type": "ICMP",
            "login_attempts": 13,
            "session_duration": 120.0,
            "encryption_used": "None",
            "ip_reputation_score": 0.0,
            "failed_logins": 13,
            "browser_type": "Unknown",
            "unusual_time_access": 1,
        }
        h_score, h_tier, h_factors = self.svc.compute_fixed_risk_score(high_payload)
        self.assertAlmostEqual(h_score, 100.0, places=2)
        self.assertEqual(h_tier, "Critical")
        self.assertEqual(len(h_factors), 6)

    def test_all_four_attack_and_all_four_normal(self) -> None:
        """Test unanimous Attack (high risk) and unanimous Normal (low risk)."""
        atk_res = self.svc.predict({
            "network_packet_size": 950,
            "protocol_type": "ICMP",
            "login_attempts": 10,
            "session_duration": 120.5,
            "encryption_used": "None",
            "ip_reputation_score": 0.12,
            "failed_logins": 7,
            "browser_type": "Unknown",
            "unusual_time_access": 1,
        })
        self.assertEqual(atk_res["model_consensus"]["status"], "unanimous_attack")
        self.assertEqual(atk_res["model_consensus"]["attack_votes"], 4)
        self.assertEqual(atk_res["risk"]["risk_tier"], "Critical")

        norm_res = self.svc.predict({
            "network_packet_size": 472,
            "protocol_type": "TCP",
            "login_attempts": 3,
            "session_duration": 1558.0,
            "encryption_used": "DES",
            "ip_reputation_score": 0.301569,
            "failed_logins": 0,
            "browser_type": "Firefox",
            "unusual_time_access": 0,
        })
        self.assertEqual(norm_res["model_consensus"]["status"], "unanimous_normal")
        self.assertEqual(norm_res["model_consensus"]["normal_votes"], 4)

    def test_model_disagreement_high_ml_prob_low_risk_and_anomaly_normal(self) -> None:
        """
        Reproduce the exact scenario: 3/4 models predict Attack (XGBoost ~99%+),
        LR predicts Normal, Heuristic Risk is 10.75 (Low), and Anomaly is Normal.
        """
        svc = MLService()
        svc.login_attempts_min = self.svc.login_attempts_min
        svc.login_attempts_max = self.svc.login_attempts_max
        svc.anomaly_scaler = self.svc.anomaly_scaler
        svc.iso_forest = self.svc.iso_forest
        svc.lof_novelty = self.svc.lof_novelty
        svc.best_model_name = "XGBoost"
        svc.metrics_summary = self.svc.metrics_summary
        svc.models = {
            "RandomForest": _mock_classifier(1, 1.0),
            "XGBoost": _mock_classifier(1, 0.9958),
            "LogisticRegression": _mock_classifier(0, 0.2491),
            "Ensemble": _mock_classifier(1, 0.7480),
        }
        svc._loaded = True

        res = svc.predict({
            "network_packet_size": 512,
            "protocol_type": "TCP",
            "login_attempts": 3,
            "session_duration": 240.0,
            "encryption_used": "AES",
            "ip_reputation_score": 0.75,
            "failed_logins": 0,
            "browser_type": "Chrome",
            "unusual_time_access": 0,
        })
        self.assertEqual(res["best_model"]["label"], "Attack")
        self.assertEqual(res["model_consensus"]["status"], "split_disagreement")
        self.assertEqual(res["model_consensus"]["attack_votes"], 3)
        self.assertEqual(res["model_consensus"]["normal_votes"], 1)
        self.assertEqual(res["risk"]["risk_tier"], "Low")
        self.assertAlmostEqual(res["risk"]["risk_score"], 10.75, places=2)
        self.assertFalse(res["anomaly"]["consensus_anomaly"])

    def test_low_ml_prob_high_risk_and_anomaly_flagged_with_normal_ml(self) -> None:
        """Test low ML attack probability with High/Critical heuristic risk and anomaly flagged."""
        svc = MLService()
        svc.login_attempts_min = self.svc.login_attempts_min
        svc.login_attempts_max = self.svc.login_attempts_max
        svc.anomaly_scaler = self.svc.anomaly_scaler
        svc.iso_forest = self.svc.iso_forest
        svc.lof_novelty = self.svc.lof_novelty
        svc.best_model_name = "XGBoost"
        svc.metrics_summary = self.svc.metrics_summary
        svc.models = {
            "RandomForest": _mock_classifier(0, 0.12),
            "XGBoost": _mock_classifier(0, 0.08),
            "LogisticRegression": _mock_classifier(0, 0.15),
            "Ensemble": _mock_classifier(0, 0.11),
        }
        svc._loaded = True

        res = svc.predict({
            "network_packet_size": 1280,
            "protocol_type": "ICMP",
            "login_attempts": 13,
            "session_duration": 1.0,
            "encryption_used": "None",
            "ip_reputation_score": 0.05,
            "failed_logins": 12,
            "browser_type": "Unknown",
            "unusual_time_access": 1,
        })
        self.assertEqual(res["best_model"]["label"], "Normal")
        self.assertEqual(res["model_consensus"]["status"], "unanimous_normal")
        self.assertEqual(res["risk"]["risk_tier"], "Critical")
        self.assertTrue(res["anomaly"]["iso_anomaly"] or res["anomaly"]["lof_novelty_anomaly"])


if __name__ == "__main__":
    unittest.main()

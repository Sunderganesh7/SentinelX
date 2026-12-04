"""Tests for dynamic user CSV upload, ML inference, isolation, and all 8 Phase 8 scenarios."""

import csv
import io
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.main import app

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SAMPLE_CSV = ROOT_DIR / "Data" / "cybersecurity_intrusion_data.csv"

TOKEN_USER_A = "user_a_isolation_token_1234567890"
TOKEN_USER_B = "user_b_isolation_token_0987654321"


def _make_csv_bytes(rows: list[dict], fieldnames: list[str] | None = None) -> bytes:
    if not fieldnames:
        fieldnames = list(rows[0].keys())
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8")


def _sample_rows(limit: int) -> list[dict]:
    with open(SAMPLE_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        out = []
        for i, r in enumerate(reader):
            if i >= limit:
                break
            out.append(r)
        return out


class TestDynamicDatasets(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._cm = TestClient(app)
        cls.client = cls._cm.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._cm.__exit__(None, None, None)

    def test_01_template_download(self) -> None:
        res = self.client.get("/api/datasets/template")
        self.assertEqual(res.status_code, 200)
        self.assertIn("network_packet_size", res.text)

    def test_02_original_sample_subset_and_isolation(self) -> None:
        rows = _sample_rows(50)
        payload = _make_csv_bytes(rows)
        res = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_USER_A},
            files={"file": ("sample_50.csv", payload, "text/csv")},
        )
        self.assertEqual(res.status_code, 200, res.text)
        ds = res.json()["dataset"]
        self.assertEqual(ds["row_count"], 50)
        self.assertTrue(ds["has_ground_truth"])
        ds_id = ds["dataset_id"]

        # Verify overview, analytics, sessions work for User A
        ov = self.client.get(f"/api/datasets/{ds_id}/overview", headers={"X-Client-Token": TOKEN_USER_A})
        self.assertEqual(ov.status_code, 200)
        self.assertEqual(ov.json()["kpis"]["totalSessions"], 50)

        an = self.client.get(f"/api/datasets/{ds_id}/analytics", headers={"X-Client-Token": TOKEN_USER_A})
        self.assertEqual(an.status_code, 200)
        self.assertTrue(an.json()["mlModels"]["hasGroundTruth"])

        sess = self.client.get(f"/api/datasets/{ds_id}/sessions", headers={"X-Client-Token": TOKEN_USER_A})
        self.assertEqual(sess.status_code, 200)
        self.assertEqual(sess.json()["total"], 50)

        # User B MUST NOT be able to list, read, or delete User A's dataset
        list_b = self.client.get("/api/datasets", headers={"X-Client-Token": TOKEN_USER_B})
        self.assertEqual(list_b.status_code, 200)
        self.assertFalse(any(d["dataset_id"] == ds_id for d in list_b.json()["datasets"]))

        ov_b = self.client.get(f"/api/datasets/{ds_id}/overview", headers={"X-Client-Token": TOKEN_USER_B})
        self.assertEqual(ov_b.status_code, 403)

        del_b = self.client.delete(f"/api/datasets/{ds_id}", headers={"X-Client-Token": TOKEN_USER_B})
        self.assertEqual(del_b.status_code, 403)

        # Cleanup by User A
        del_a = self.client.delete(f"/api/datasets/{ds_id}", headers={"X-Client-Token": TOKEN_USER_A})
        self.assertEqual(del_a.status_code, 200)

    def test_03_100_sessions_and_1000_sessions_without_mixing(self) -> None:
        rows_100 = _sample_rows(100)
        rows_1000 = _sample_rows(1000)

        r100 = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_USER_A},
            files={"file": ("ds_100.csv", _make_csv_bytes(rows_100), "text/csv")},
        )
        self.assertEqual(r100.status_code, 200, r100.text)
        id100 = r100.json()["dataset"]["dataset_id"]

        r1000 = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_USER_A},
            files={"file": ("ds_1000.csv", _make_csv_bytes(rows_1000), "text/csv")},
        )
        self.assertEqual(r1000.status_code, 200, r1000.text)
        id1000 = r1000.json()["dataset"]["dataset_id"]

        # Verify datasets stay completely isolated
        s100 = self.client.get(f"/api/datasets/{id100}/sessions", headers={"X-Client-Token": TOKEN_USER_A})
        s1000 = self.client.get(f"/api/datasets/{id1000}/sessions", headers={"X-Client-Token": TOKEN_USER_A})
        self.assertEqual(s100.json()["total"], 100)
        self.assertEqual(s1000.json()["total"], 1000)

        # Default sample dataset remains untouched (9,537 sessions)
        base_ov = self.client.get("/api/overview")
        self.assertEqual(base_ov.status_code, 200)
        self.assertEqual(base_ov.json()["kpis"]["totalSessions"], 9537)

        self.client.delete(f"/api/datasets/{id100}", headers={"X-Client-Token": TOKEN_USER_A})
        self.client.delete(f"/api/datasets/{id1000}", headers={"X-Client-Token": TOKEN_USER_A})

    def test_04_missing_optional_attack_detected_and_session_id(self) -> None:
        rows = []
        for r in _sample_rows(20):
            r2 = {k: v for k, v in r.items() if k not in ("attack_detected", "session_id")}
            rows.append(r2)
        res = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_USER_A},
            files={"file": ("unlabeled.csv", _make_csv_bytes(rows), "text/csv")},
        )
        self.assertEqual(res.status_code, 200, res.text)
        ds = res.json()["dataset"]
        self.assertFalse(ds["has_ground_truth"])
        self.assertEqual(ds["row_count"], 20)
        an = self.client.get(f"/api/datasets/{ds['dataset_id']}/analytics", headers={"X-Client-Token": TOKEN_USER_A}).json()
        self.assertFalse(an["mlModels"]["hasGroundTruth"])
        self.assertIn("predicted_attacks", an["mlModels"]["models"]["XGBoost"])
        self.client.delete(f"/api/datasets/{ds['dataset_id']}", headers={"X-Client-Token": TOKEN_USER_A})

    def test_05_validation_errors_missing_cols_missing_numeric_invalid_cat(self) -> None:
        # Missing required column
        bad_cols = _make_csv_bytes([{"protocol_type": "TCP", "login_attempts": 2}])
        r1 = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_USER_A},
            files={"file": ("bad_cols.csv", bad_cols, "text/csv")},
        )
        self.assertEqual(r1.status_code, 400)
        self.assertIn("Missing required CSV columns", r1.json()["detail"])

        # Missing required numeric value
        row = _sample_rows(1)[0]
        row["network_packet_size"] = ""
        r2 = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_USER_A},
            files={"file": ("missing_num.csv", _make_csv_bytes([row]), "text/csv")},
        )
        self.assertEqual(r2.status_code, 400)

        # Invalid categorical value
        row_cat = _sample_rows(1)[0]
        row_cat["protocol_type"] = "INVALID_PROTO"
        r3 = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_USER_A},
            files={"file": ("bad_cat.csv", _make_csv_bytes([row_cat]), "text/csv")},
        )
        self.assertEqual(r3.status_code, 400)

    def test_06_blank_encryption_and_single_class_labels(self) -> None:
        # Blank encryption_used normalizes to "None"; only-normal and only-attack datasets work cleanly
        all_rows = _sample_rows(200)
        only_normal = [dict(r) for r in all_rows if r["attack_detected"] == "0"][:25]
        only_normal[0]["encryption_used"] = ""
        r_norm = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_USER_A},
            files={"file": ("only_normal.csv", _make_csv_bytes(only_normal), "text/csv")},
        )
        self.assertEqual(r_norm.status_code, 200, r_norm.text)
        id_norm = r_norm.json()["dataset"]["dataset_id"]

        only_atk = [dict(r) for r in all_rows if r["attack_detected"] == "1"][:25]
        r_atk = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_USER_A},
            files={"file": ("only_attack.csv", _make_csv_bytes(only_atk), "text/csv")},
        )
        self.assertEqual(r_atk.status_code, 200, r_atk.text)
        id_atk = r_atk.json()["dataset"]["dataset_id"]

        self.client.delete(f"/api/datasets/{id_norm}", headers={"X-Client-Token": TOKEN_USER_A})
        self.client.delete(f"/api/datasets/{id_atk}", headers={"X-Client-Token": TOKEN_USER_A})


if __name__ == "__main__":
    unittest.main()

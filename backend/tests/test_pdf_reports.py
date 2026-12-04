"""Tests for SentinelX Investigation PDF and Security Operations Enterprise PDF reports."""

import csv
import io
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.main import app

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SAMPLE_CSV = ROOT_DIR / "Data" / "cybersecurity_intrusion_data.csv"
TOKEN_A = "pdf_test_user_a_1234567890abcdef"
TOKEN_B = "pdf_test_user_b_0987654321fedcba"


def _sample_csv_bytes(limit: int, drop_label: bool = False) -> bytes:
    with open(SAMPLE_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = []
        for i, r in enumerate(reader):
            if i >= limit:
                break
            if drop_label:
                r = {k: v for k, v in r.items() if k != "attack_detected"}
            rows.append(r)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue().encode("utf-8")


class TestPdfReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._cm = TestClient(app)
        cls.client = cls._cm.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._cm.__exit__(None, None, None)

    def test_01_investigation_pdf_sample_dataset(self) -> None:
        res = self.client.get("/api/reports/investigation/pdf?dataset_id=sample")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("content-type"), "application/pdf")
        self.assertIn("SentinelX_Investigation_Report_RPT-INV-", res.headers.get("content-disposition", ""))
        self.assertTrue(res.content.startswith(b"%PDF-"))
        self.assertGreater(len(res.content), 15000)

    def test_02_investigation_pdf_100_unlabeled_and_1000_labeled_csv(self) -> None:
        r100 = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_A},
            files={"file": ("inv_100.csv", _sample_csv_bytes(100, drop_label=True), "text/csv")},
        )
        self.assertEqual(r100.status_code, 200)
        id100 = r100.json()["dataset"]["dataset_id"]

        pdf100 = self.client.get(
            f"/api/reports/investigation/pdf?dataset_id={id100}",
            headers={"X-Client-Token": TOKEN_A},
        )
        self.assertEqual(pdf100.status_code, 200)
        self.assertTrue(pdf100.content.startswith(b"%PDF-"))
        self.assertGreater(len(pdf100.content), 15000)

        # User B cannot download User A's investigation PDF
        forbidden = self.client.get(
            f"/api/reports/investigation/pdf?dataset_id={id100}",
            headers={"X-Client-Token": TOKEN_B},
        )
        self.assertEqual(forbidden.status_code, 403)

        r1000 = self.client.post(
            "/api/datasets/upload",
            headers={"X-Client-Token": TOKEN_A},
            files={"file": ("inv_1000.csv", _sample_csv_bytes(1000, drop_label=False), "text/csv")},
        )
        self.assertEqual(r1000.status_code, 200)
        id1000 = r1000.json()["dataset"]["dataset_id"]

        pdf1000 = self.client.get(
            f"/api/reports/investigation/pdf?dataset_id={id1000}",
            headers={"X-Client-Token": TOKEN_A},
        )
        self.assertEqual(pdf1000.status_code, 200)
        self.assertTrue(pdf1000.content.startswith(b"%PDF-"))
        self.assertGreater(len(pdf1000.content), 15000)

        self.client.delete(f"/api/datasets/{id100}", headers={"X-Client-Token": TOKEN_A})
        self.client.delete(f"/api/datasets/{id1000}", headers={"X-Client-Token": TOKEN_A})

    def test_03_secops_enterprise_pdf_report(self) -> None:
        res = self.client.get("/api/security-operations/report")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("content-type"), "application/pdf")
        self.assertIn("SentinelX_Security_Operations_Report_RPT-SOP-", res.headers.get("content-disposition", ""))
        self.assertTrue(res.content.startswith(b"%PDF-"))
        self.assertGreater(len(res.content), 15000)


if __name__ == "__main__":
    unittest.main()

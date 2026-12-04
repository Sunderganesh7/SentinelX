"""
Enterprise PDF Report Generator for SentinelX – Intelligent Cyber Defense Platform.
Generates publication-grade, multi-page PDF reports with Cover Page, KPI Cards,
embedded Matplotlib charts, alternating-row tables, running headers/footers, and
page numbers using fpdf2 + matplotlib (in-memory BytesIO, zero temp-file leaks).
"""

import io
import json
import uuid
from datetime import datetime, timezone
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from fpdf import FPDF
from fpdf.fonts import FontFace
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models import (
    AIInvestigationReport,
    HistoricalSession,
    SecOpsAlert,
    SecOpsCorrelation,
    SecOpsNotification,
    SecOpsWorkflowRule,
    SecurityIncident,
    UploadedDatasetSession,
    VulnerabilityFinding,
)
from backend.services import dataset_service
from backend.services.ml_service import ml_service

# ── Enterprise Print-Friendly Colour Palette (High Contrast) ──────────────
NAVY = (23, 50, 77)          # #17324D Primary headings
SLATE_BLUE = (54, 86, 111)   # #36566F Secondary headings
CHARCOAL = (38, 50, 56)      # #263238 Main body text
MUTED_TEXT = (89, 103, 115)  # #596773 Secondary / muted text
BORDER_COL = (170, 180, 190) # #AAB4BE Borders and grid lines
TBL_HDR_BG = (234, 240, 245) # #EAF0F5 Table header background
ROW_ALT = (245, 247, 250)    # #F5F7FA Alternate table rows
WHITE = (255, 255, 255)      # #FFFFFF Page background
INFO_BLUE = (39, 103, 165)   # #2767A5 Informational accent

SEV_RGB = {
    "Critical": (180, 35, 24),   # #B42318
    "High": (198, 93, 11),       # #C65D0B
    "Medium": (166, 107, 0),     # #A66B00
    "Low": (40, 122, 75),        # #287A4B
}


def _safe(text: Any, max_len: int | None = None) -> str:
    s = str(text if text is not None else "N/A")
    s = s.replace("\u2014", "-").replace("\u2013", "-").replace("\u2022", "*").replace("\u00b7", "|")
    s = s.encode("latin-1", "replace").decode("latin-1")
    if max_len and len(s) > max_len:
        return s[: max_len - 3] + "..."
    return s


def _now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class SentinelXPDF(FPDF):
    """Custom FPDF subclass with enterprise running headers and footers."""

    def __init__(self, report_title: str, report_id: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.report_title = report_title
        self.report_id = report_id
        self.set_margins(15, 20, 15)
        self.set_auto_page_break(auto=True, margin=18)
        self.alias_nb_pages()

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_y(8)
        self.set_font("Helvetica", "B", 8.5)
        self.set_text_color(*NAVY)
        self.cell(105, 5, _safe(f"SentinelX  |  {self.report_title}"), align="L")
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*MUTED_TEXT)
        self.cell(75, 5, _safe(f"Report ID: {self.report_id}"), align="R", new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(*BORDER_COL)
        self.set_line_width(0.4)
        self.line(15, 14.5, 195, 14.5)
        self.set_y(19)

    def footer(self) -> None:
        if self.page_no() == 1:
            return
        self.set_y(-13)
        self.set_draw_color(*BORDER_COL)
        self.set_line_width(0.25)
        self.line(15, self.get_y() - 1.5, 195, self.get_y() - 1.5)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*MUTED_TEXT)
        self.cell(120, 5, "SentinelX - Intelligent Cyber Defense Platform  |  Confidential SOC Report", align="L")
        self.cell(60, 5, f"Page {self.page_no()} of {{nb}}", align="R")

    def add_cover_page(
        self,
        title: str,
        subtitle: str,
        meta_rows: list[tuple[str, str]],
        classification: str = "CONFIDENTIAL - SECURITY OPERATIONS",
    ) -> None:
        self.add_page()
        # Clean top enterprise accent rule on crisp white page
        self.set_fill_color(*NAVY)
        self.rect(0, 0, 210, 5, style="F")
        self.set_fill_color(*INFO_BLUE)
        self.rect(0, 5, 210, 1.5, style="F")

        # Wordmark
        self.set_xy(18, 24)
        self.set_font("Helvetica", "B", 14)
        self.set_text_color(*NAVY)
        self.cell(174, 7, "SENTINELX", new_x="LMARGIN", new_y="NEXT")
        self.set_x(18)
        self.set_font("Helvetica", "B", 8.5)
        self.set_text_color(*SLATE_BLUE)
        self.cell(174, 5, "INTELLIGENT CYBER DEFENSE PLATFORM", new_x="LMARGIN", new_y="NEXT")

        # Report Title
        self.set_xy(18, 46)
        self.set_font("Helvetica", "B", 22)
        self.set_text_color(*NAVY)
        self.multi_cell(174, 10.5, _safe(title), new_x="LMARGIN", new_y="NEXT")

        self.set_x(18)
        self.ln(2)
        self.set_font("Helvetica", "", 11)
        self.set_text_color(*CHARCOAL)
        self.multi_cell(174, 6, _safe(subtitle), new_x="LMARGIN", new_y="NEXT")

        # Classification pill (high-contrast light tint + dark navy text)
        self.set_xy(18, 92)
        self.set_fill_color(*TBL_HDR_BG)
        self.set_draw_color(*BORDER_COL)
        self.set_text_color(*NAVY)
        self.set_font("Helvetica", "B", 8.5)
        self.cell(86, 7.5, _safe(f"  {classification}"), border=1, fill=True)

        # Metadata card
        self.set_xy(18, 114)
        self.set_font("Helvetica", "B", 10.5)
        self.set_text_color(*NAVY)
        self.cell(174, 8, "REPORT METADATA & SCOPE", new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(*NAVY)
        self.set_line_width(0.5)
        self.line(18, self.get_y(), 192, self.get_y())
        self.ln(4)

        for idx, (k, v) in enumerate(meta_rows):
            fill = idx % 2 == 0
            self.set_x(18)
            self.set_draw_color(*BORDER_COL)
            self.set_line_width(0.32)
            self.set_fill_color(*(ROW_ALT if fill else WHITE))
            self.set_font("Helvetica", "B", 9.5)
            self.set_text_color(*SLATE_BLUE)
            self.cell(62, 9, _safe(f"  {k}"), border=1, fill=True)
            self.set_font("Helvetica", "", 9.5)
            self.set_text_color(*CHARCOAL)
            self.cell(112, 9, _safe(f"  {v}"), border=1, fill=True, new_x="LMARGIN", new_y="NEXT")

        # Bottom notice on cover
        self.set_xy(18, 258)
        self.set_draw_color(*BORDER_COL)
        self.line(18, 255, 192, 255)
        self.set_font("Helvetica", "", 8.5)
        self.set_text_color(*MUTED_TEXT)
        self.multi_cell(
            174,
            4.5,
            "Generated by SentinelX Analytics & SOC Engine. All ML classifications and AI-generated narratives "
            "are decision-support assessments and must be verified by authorized security analysts.",
        )

    def section_heading(self, num: str, title: str) -> None:
        if self.get_y() > 232:
            self.add_page()
        self.ln(3)
        self.set_x(15)
        self.set_fill_color(*TBL_HDR_BG)
        self.set_draw_color(*BORDER_COL)
        self.set_line_width(0.35)
        self.set_text_color(*NAVY)
        self.set_font("Helvetica", "B", 10.5)
        self.cell(180, 8, _safe(f"  {num}. {title.upper()}"), border="B", fill=True, new_x="LMARGIN", new_y="NEXT")
        self.ln(3)

    def body_para(self, text: str, bold_prefix: str | None = None) -> None:
        self.set_x(15)
        self.set_font("Helvetica", "", 9.5)
        self.set_text_color(*CHARCOAL)
        if bold_prefix:
            self.set_font("Helvetica", "B", 9.5)
            self.set_text_color(*NAVY)
            self.write(5.2, _safe(bold_prefix + " "))
            self.set_font("Helvetica", "", 9.5)
            self.set_text_color(*CHARCOAL)
        self.multi_cell(180, 5.2, _safe(text), new_x="LMARGIN", new_y="NEXT")
        self.ln(1.5)

    def kpi_row(self, cards: list[tuple[str, str, str]]) -> None:
        """Render 4 equal-width KPI boxes across 180mm with high-contrast white/light styling."""
        if self.get_y() > 248:
            self.add_page()
        y0 = self.get_y()
        w = 42.75
        gap = 3.0
        for i, (label, val, sub) in enumerate(cards[:4]):
            x = 15 + i * (w + gap)
            self.set_fill_color(*ROW_ALT)
            self.set_draw_color(*BORDER_COL)
            self.set_line_width(0.35)
            self.rect(x, y0, w, 21, style="FD")
            self.set_fill_color(*INFO_BLUE)
            self.rect(x, y0, w, 1.4, style="F")

            self.set_xy(x + 2.5, y0 + 2.8)
            self.set_font("Helvetica", "B", 7.2)
            self.set_text_color(*SLATE_BLUE)
            self.cell(w - 5, 4, _safe(label.upper(), 24))

            self.set_xy(x + 2.5, y0 + 7.5)
            self.set_font("Helvetica", "B", 13)
            self.set_text_color(*NAVY)
            self.cell(w - 5, 6.5, _safe(val, 16))

            self.set_xy(x + 2.5, y0 + 14.8)
            self.set_font("Helvetica", "", 7.2)
            self.set_text_color(*MUTED_TEXT)
            self.cell(w - 5, 4, _safe(sub, 26))
        self.set_y(y0 + 25)

    def draw_table(
        self,
        headers: list[str],
        rows: list[list[str]],
        col_widths: list[float],
        empty_msg: str = "No records available.",
    ) -> None:
        if not rows:
            self.body_para(empty_msg)
            return

        if self.get_y() > 246:
            self.add_page()

        # Normalize col_widths to fit exactly 180mm printable width
        total_w = sum(col_widths) or 180.0
        scaled_widths = tuple(round(w * (180.0 / total_w), 2) for w in col_widths)

        self.set_x(15)
        self.set_draw_color(*BORDER_COL)
        self.set_line_width(0.35)
        self.set_font("Helvetica", "", 8.2)
        self.set_text_color(*CHARCOAL)

        headings_style = FontFace(
            emphasis="BOLD",
            color=NAVY,
            fill_color=TBL_HDR_BG,
            size_pt=8.2,
        )

        with self.table(
            borders_layout="ALL",
            repeat_headings=1,
            cell_fill_mode="ROWS",
            cell_fill_color=ROW_ALT,
            headings_style=headings_style,
            col_widths=scaled_widths,
            width=180,
            padding=(2.3, 2.6),
            line_height=4.8,
            text_align="LEFT",
        ) as table:
            hdr = table.row()
            for h in headers:
                hdr.cell(_safe(h))
            for r in rows:
                tr = table.row()
                for cell_val in r:
                    tr.cell(_safe(cell_val))
        self.ln(4)


def _chart_to_bytes(fig: plt.Figure) -> io.BytesIO:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=180, bbox_inches="tight", facecolor="#ffffff")
    plt.close(fig)
    buf.seek(0)
    return buf


def _make_bar_chart(
    title: str,
    labels: list[str],
    values: list[float],
    colors: list[str],
    ylabel: str = "Count",
) -> io.BytesIO:
    fig, ax = plt.subplots(figsize=(5.6, 2.6))
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    bars = ax.bar(labels, values, color=colors, width=0.50, edgecolor="#596773", linewidth=0.5)
    ax.set_title(title, fontsize=10, fontweight="bold", color="#17324D", pad=10)
    ax.set_ylabel(ylabel, fontsize=8.5, color="#36566F")
    ax.tick_params(axis="both", labelsize=8.5, colors="#263238")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#AAB4BE")
    ax.spines["bottom"].set_color("#AAB4BE")
    ax.grid(axis="y", linestyle="--", alpha=0.45, color="#AAB4BE")
    ax.set_axisbelow(True)
    max_v = max(values) if values else 1
    ax.set_ylim(0, max(max_v * 1.24, 1))
    for b, v in zip(bars, values):
        ax.text(
            b.get_x() + b.get_width() / 2,
            b.get_height() + max(max_v * 0.03, 0.04),
            f"{int(v):,}" if isinstance(v, (int,)) or float(v).is_integer() else f"{v:.1f}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color="#17324D",
        )
    return _chart_to_bytes(fig)


# ═══════════════════════════════════════════════════════════════════════════
# PART A: INVESTIGATION PDF REPORT (SAMPLE + DYNAMIC USER CSV)
# ═══════════════════════════════════════════════════════════════════════════

def generate_investigation_pdf(
    db: Session,
    dataset_id: str = "sample",
    client_token: str = "",
) -> tuple[bytes, str]:
    """Build a comprehensive SentinelX Cybersecurity Investigation PDF for sample or uploaded CSV."""
    report_id = f"RPT-INV-{uuid.uuid4().hex[:8].upper()}"

    if dataset_id and dataset_id != "sample":
        token_hash = dataset_service.hash_client_token(client_token)
        ds = dataset_service.get_owned_dataset(db, dataset_id, token_hash)
        ov = json.loads(ds.overview_json)
        an = json.loads(ds.analytics_json)
        dataset_name = ds.name
        dataset_type = "Uploaded User CSV Dataset"
        has_gt = bool(ds.has_ground_truth)
        rows_sample = db.scalars(
            select(UploadedDatasetSession).where(UploadedDatasetSession.dataset_id == ds.dataset_id)
        ).all()
        enc_none = sum(1 for r in rows_sample if r.encryption_used == "None")
        enc_des = sum(1 for r in rows_sample if r.encryption_used == "DES")
        unusual_cnt = sum(1 for r in rows_sample if r.unusual_time_access == 1)
        high_fail_cnt = sum(1 for r in rows_sample if r.failed_logins >= 3)
        low_ip_cnt = sum(1 for r in rows_sample if r.ip_reputation_score <= 0.35)
    else:
        dataset_name = "cybersecurity_intrusion_data.csv"
        dataset_type = "Default Sample Dataset"
        has_gt = True
        rows_sample = db.scalars(select(HistoricalSession)).all()
        total = len(rows_sample)
        if total == 0:
            raise ValueError("No sample historical sessions available in database.")
        attacks = sum(1 for r in rows_sample if r.attack_detected == 1)
        avg_risk = round(sum(r.risk_score for r in rows_sample) / total, 2)
        consensus = sum(1 for r in rows_sample if r.consensus_anomaly)
        iso_cnt = sum(1 for r in rows_sample if r.iso_anomaly)
        lof_cnt = sum(1 for r in rows_sample if r.lof_anomaly)
        tier_map = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        proto_map: dict[str, list[int]] = {}
        for r in rows_sample:
            tier_map[r.risk_tier] = tier_map.get(r.risk_tier, 0) + 1
            if r.protocol_type not in proto_map:
                proto_map[r.protocol_type] = [0, 0]
            proto_map[r.protocol_type][0] += 1
            proto_map[r.protocol_type][1] += 1 if r.attack_detected == 1 else 0
        ov = {
            "kpis": {
                "totalSessions": total,
                "attackSessions": attacks,
                "normalSessions": total - attacks,
                "attackRatePct": round(attacks / total * 100, 2),
                "avgRiskScore": avg_risk,
                "consensusAnomalies": consensus,
                "bestModel": ml_service.best_model_name,
                "bestModelAuc": ml_service.metrics_summary.get(ml_service.best_model_name, {}).get("roc_auc", "N/A"),
            },
            "overview": {
                "riskTierCounts": tier_map,
                "protocolStats": [
                    {"protocol": k, "total": v[0], "attacks": v[1], "rate": round(v[1] / v[0] * 100, 2) if v[0] else 0.0}
                    for k, v in proto_map.items()
                ],
            },
        }
        an = {
            "mlModels": {"models": ml_service.metrics_summary, "hasGroundTruth": True},
            "anomaly": {
                "summary": {
                    "isoAnomalies": iso_cnt,
                    "lofAnomalies": lof_cnt,
                    "consensusAnomalies": consensus,
                    "attacksInConsensus": sum(1 for r in rows_sample if r.consensus_anomaly and r.attack_detected == 1),
                }
            },
        }
        enc_none = sum(1 for r in rows_sample if r.encryption_used == "None")
        enc_des = sum(1 for r in rows_sample if r.encryption_used == "DES")
        unusual_cnt = sum(1 for r in rows_sample if r.unusual_time_access == 1)
        high_fail_cnt = sum(1 for r in rows_sample if r.failed_logins >= 3)
        low_ip_cnt = sum(1 for r in rows_sample if r.ip_reputation_score <= 0.35)

    kpis = ov["kpis"]
    total_n = int(kpis["totalSessions"])
    atk_n = int(kpis["attackSessions"])
    norm_n = int(kpis.get("normalSessions", total_n - atk_n))
    atk_rate = float(kpis["attackRatePct"])
    avg_risk = float(kpis["avgRiskScore"])
    raw_tiers = ov["overview"]["riskTierCounts"]
    tiers = (
        {item["tier"]: item["count"] for item in raw_tiers}
        if isinstance(raw_tiers, list)
        else raw_tiers
    )
    protos = ov["overview"]["protocolStats"]
    anom_sum = an.get("anomaly", {}).get("summary", {})
    ml_models = an.get("mlModels", {}).get("models", {})

    pdf = SentinelXPDF("Cybersecurity Investigation Report", report_id)
    pdf.add_cover_page(
        title="Cybersecurity Investigation Report",
        subtitle="Comprehensive ML Threat Classification, Composite Risk Scoring & Anomaly Detection Analysis",
        meta_rows=[
            ("Report ID", report_id),
            ("Platform", "SentinelX - Intelligent Cyber Defense Platform"),
            ("Dataset Filename", dataset_name),
            ("Dataset Type", dataset_type),
            ("Ground-Truth Labels", "Present (attack_detected)" if has_gt else "Not Provided (ML Predicted Only)"),
            ("Total Analyzed Sessions", f"{total_n:,}"),
            ("Generated At", _now_str()),
        ],
    )

    # Page 2: Executive Summary + Dataset Info + Risk Chart
    pdf.add_page()
    pdf.section_heading("1", "Executive Summary")
    pdf.kpi_row([
        ("Total Sessions", f"{total_n:,}", dataset_type),
        ("Malicious / Predicted", f"{atk_n:,}", f"{atk_rate:.1f}% of sessions"),
        ("Avg Risk Score", f"{avg_risk:.1f} / 100", f"Critical: {tiers.get('Critical', 0):,}"),
        ("Consensus Anomalies", f"{anom_sum.get('consensusAnomalies', 0):,}", "IF + LOF overlap"),
    ])
    pdf.body_para(
        f"SentinelX analyzed {total_n:,} network sessions from '{dataset_name}'. "
        f"{'Ground-truth labels were provided; ' if has_gt else 'Unlabeled traffic was scored using persisted ML models; '}"
        f"{atk_n:,} sessions ({atk_rate:.1f}%) were flagged as malicious and {norm_n:,} ({100 - atk_rate:.1f}%) as normal. "
        f"Composite risk scoring identified {tiers.get('Critical', 0):,} Critical and {tiers.get('High', 0):,} High-risk sessions."
    )

    pdf.section_heading("2", "Dataset Information")
    pdf.draw_table(
        headers=["Attribute", "Value"],
        rows=[
            ["Dataset Name", dataset_name],
            ["Dataset Source Type", dataset_type],
            ["Total Records / Accepted", f"{total_n:,} / {total_n:,} (100% validated)"],
            ["Ground-Truth Availability", "Yes (attack_detected column present)" if has_gt else "No (unlabeled inference)"],
            ["Processing Status", "Completed (ML + Risk Scoring + Anomaly Detection)"],
        ],
        col_widths=[65, 115],
    )

    pdf.section_heading("3", "Risk Assessment & Tier Distribution")
    tier_order = ["Critical", "High", "Medium", "Low"]
    tier_rows = [
        [
            t,
            f"{tiers.get(t, 0):,}",
            f"{(tiers.get(t, 0) / total_n * 100):.1f}%" if total_n else "0.0%",
        ]
        for t in tier_order
    ]
    pdf.draw_table(headers=["Risk Tier", "Session Count", "Share (%)"], rows=tier_rows, col_widths=[60, 60, 60])

    risk_chart = _make_bar_chart(
        "Risk Tier Distribution",
        tier_order,
        [tiers.get(t, 0) for t in tier_order],
        ["#B42318", "#C65D0B", "#A66B00", "#287A4B"],
        "Sessions",
    )
    pdf.image(risk_chart, x=22, w=162)
    pdf.ln(3)

    # Page 3: Threat Detection, Protocol Analysis, ML Analysis & Anomaly Detection
    pdf.add_page()
    pdf.section_heading("4", "Threat Detection & Protocol Analysis")
    proto_rows = []
    proto_labels, proto_rates = [], []
    for p in protos:
        tot_p = int(p.get("total", 0))
        atk_p = int(p.get("attacks", 0))
        rate_p = float(p.get("attackRate", p.get("rate", (atk_p / tot_p * 100) if tot_p else 0.0)))
        proto_rows.append([str(p["protocol"]), f"{tot_p:,}", f"{atk_p:,}", f"{rate_p:.1f}%"])
        proto_labels.append(str(p["protocol"]))
        proto_rates.append(round(rate_p, 1))
    pdf.draw_table(
        headers=["Protocol", "Total Sessions", "Flagged Attacks", "Attack Rate (%)"],
        rows=proto_rows,
        col_widths=[45, 45, 45, 45],
    )
    if proto_labels:
        proto_chart = _make_bar_chart(
            "Attack Rate by Protocol (%)",
            proto_labels,
            proto_rates,
            ["#2767A5", "#36566F", "#C65D0B"][: len(proto_labels)],
            "Attack Rate %",
        )
        pdf.image(proto_chart, x=22, w=162)
        pdf.ln(3)

    pdf.section_heading("5", "Machine Learning Analysis")
    ml_rows = []
    for name, m in ml_models.items():
        if has_gt:
            ml_rows.append([
                name,
                str(m.get("roc_auc", "N/A")),
                str(m.get("accuracy", "N/A")),
                str(m.get("precision_attack", "N/A")),
                str(m.get("recall_attack", "N/A")),
                str(m.get("f1_attack", "N/A")),
            ])
        else:
            ml_rows.append([
                name,
                f"{m.get('predicted_attacks', 'N/A')}",
                f"{m.get('predicted_attack_rate', 'N/A')}%",
                str(m.get("mean_attack_prob", "N/A")),
                "N/A (Unlabeled)",
                "N/A (Unlabeled)",
            ])
    if has_gt:
        pdf.draw_table(
            headers=["Model", "ROC-AUC", "Accuracy", "Precision", "Recall", "F1 Score"],
            rows=ml_rows,
            col_widths=[45, 27, 27, 27, 27, 27],
        )
    else:
        pdf.draw_table(
            headers=["Model", "Pred. Attacks", "Pred. Rate", "Mean Prob", "Precision", "F1 Score"],
            rows=ml_rows,
            col_widths=[42, 28, 26, 26, 29, 29],
        )

    pdf.section_heading("6", "Anomaly Detection")
    iso_n = int(anom_sum.get("isoAnomalies", 0))
    lof_n = int(anom_sum.get("lofAnomalies", 0))
    cons_n = int(anom_sum.get("consensusAnomalies", 0))
    pdf.draw_table(
        headers=["Detector", "Flagged Sessions", "Share of Total", "Notes"],
        rows=[
            ["Isolation Forest", f"{iso_n:,}", f"{(iso_n / total_n * 100):.1f}%" if total_n else "0.0%", "Unsupervised tree isolation"],
            ["Local Outlier Factor", f"{lof_n:,}", f"{(lof_n / total_n * 100):.1f}%" if total_n else "0.0%", "Density-based novelty detector"],
            ["Consensus (IF + LOF)", f"{cons_n:,}", f"{(cons_n / total_n * 100):.1f}%" if total_n else "0.0%", f"{anom_sum.get('attacksInConsensus', 0):,} overlap with flagged attacks"],
        ],
        col_widths=[48, 36, 32, 64],
    )

    pdf.section_heading("7", "Security Findings, Recommendations & Disclaimer")
    pdf.draw_table(
        headers=["Observed Risk Indicator", "Affected Sessions", "Percentage"],
        rows=[
            ["Unencrypted Traffic (Encryption: None)", f"{enc_none:,}", f"{(enc_none / total_n * 100):.1f}%" if total_n else "0.0%"],
            ["Weak Legacy Cipher (Encryption: DES)", f"{enc_des:,}", f"{(enc_des / total_n * 100):.1f}%" if total_n else "0.0%"],
            ["Elevated Failed Logins (>= 3 failures)", f"{high_fail_cnt:,}", f"{(high_fail_cnt / total_n * 100):.1f}%" if total_n else "0.0%"],
            ["Unusual Time Access Flagged", f"{unusual_cnt:,}", f"{(unusual_cnt / total_n * 100):.1f}%" if total_n else "0.0%"],
            ["Poor IP Reputation (Score <= 0.35)", f"{low_ip_cnt:,}", f"{(low_ip_cnt / total_n * 100):.1f}%" if total_n else "0.0%"],
        ],
        col_widths=[88, 46, 46],
    )
    pdf.body_para(
        "Prioritize triage of Critical and High-risk sessions in Session Inspector, enforce AES encryption to eliminate "
        "unencrypted/DES sessions, rate-limit repeated failed authentications, and correlate consensus anomalies against host logs.",
        bold_prefix="Recommendations:",
    )
    pdf.body_para(
        "Machine learning predictions, composite risk scores, and anomaly flags are probabilistic assessments generated from "
        "tabular session features—they are not standalone proof of confirmed security incidents and require analyst verification.",
        bold_prefix="Disclaimer:",
    )

    return bytes(pdf.output()), report_id


# ═══════════════════════════════════════════════════════════════════════════
# PART B: ENTERPRISE SECURITY OPERATIONS & ALERT MANAGEMENT PDF REPORT
# ═══════════════════════════════════════════════════════════════════════════

def generate_secops_enterprise_pdf(
    db: Session,
    severity: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
) -> tuple[bytes, str]:
    """Generate an enterprise-grade SentinelX Security Operations & Alert Management PDF."""
    report_id = f"RPT-SOP-{uuid.uuid4().hex[:8].upper()}"

    stmt = select(SecOpsAlert)
    if severity and severity != "All":
        stmt = stmt.where(SecOpsAlert.severity == severity)
    if date_from:
        stmt = stmt.where(SecOpsAlert.detected_at >= datetime.fromisoformat(date_from.strip()))
    if date_to:
        d_to_str = date_to.strip() + ("T23:59:59" if len(date_to.strip()) == 10 else "")
        stmt = stmt.where(SecOpsAlert.detected_at <= datetime.fromisoformat(d_to_str))

    alerts = db.scalars(stmt.order_by(SecOpsAlert.priority_score.desc())).all()
    corrs = db.scalars(select(SecOpsCorrelation)).all()
    incidents = db.scalars(select(SecurityIncident).order_by(SecurityIncident.updated_at.desc())).all()
    workflows = db.scalars(select(SecOpsWorkflowRule)).all()
    notifications = db.scalars(select(SecOpsNotification).order_by(SecOpsNotification.created_at.desc())).all()
    ai_reports = db.scalars(select(AIInvestigationReport).order_by(AIInvestigationReport.created_at.desc())).all()

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    resolved_cnt = 0
    for a in alerts:
        sev_counts[a.severity] = sev_counts.get(a.severity, 0) + 1
        if str(a.status).lower() in ("resolved", "closed"):
            resolved_cnt += 1
    unresolved_cnt = len(alerts) - resolved_cnt

    total_notifs = len(notifications)
    unread_notifs = sum(1 for n in notifications if not n.is_read)
    read_notifs = total_notifs - unread_notifs

    active_inc = [i for i in incidents if str(i.status).lower() not in ("resolved", "closed")]
    resolved_inc = [i for i in incidents if str(i.status).lower() in ("resolved", "closed")]
    executed_wf = sum(int(w.execution_count or 0) for w in workflows)

    period_label = (
        f"{date_from or 'Start'} to {date_to or 'Present'}"
        if (date_from or date_to)
        else "All Recorded Telemetry"
    )

    pdf = SentinelXPDF("Security Operations & Alert Management Report", report_id)
    pdf.add_cover_page(
        title="Security Operations & Alert Management Report",
        subtitle="Centralized Alert Correlation, Incident Triage, Safe Automated Workflows & Gemini Advisory Summary",
        meta_rows=[
            ("Report ID", report_id),
            ("Platform", "SentinelX - Intelligent Cyber Defense Platform"),
            ("Reporting Period", period_label),
            ("Severity Filter", severity or "All Severities"),
            ("Total Alerts Covered", f"{len(alerts):,}"),
            ("Total Incidents Covered", f"{len(incidents):,} ({len(active_inc)} active / {len(resolved_inc)} resolved)"),
            ("Unread Notifications", f"{unread_notifs:,} of {total_notifs:,} total"),
            ("Generated At", _now_str()),
        ],
        classification="INTERNAL - SOC OPERATIONS",
    )

    # Page 2: Executive Summary + Chart + Correlation
    pdf.add_page()
    pdf.section_heading("1", "Security Operations Executive Summary")
    pdf.kpi_row([
        ("Total Alerts", f"{len(alerts):,}", f"{unresolved_cnt:,} open / {resolved_cnt:,} resolved"),
        ("Critical & High", f"{sev_counts['Critical'] + sev_counts['High']:,}", f"Crit: {sev_counts['Critical']} | High: {sev_counts['High']}"),
        ("Notifications", f"{unread_notifs:,} Unread", f"{read_notifs:,} read / {total_notifs:,} total"),
        ("Active Incidents", f"{len(active_inc):,}", f"{executed_wf:,} workflow runs"),
    ])

    sev_chart = _make_bar_chart(
        "Alert Severity Distribution",
        ["Critical", "High", "Medium", "Low"],
        [sev_counts["Critical"], sev_counts["High"], sev_counts["Medium"], sev_counts["Low"]],
        ["#B42318", "#C65D0B", "#A66B00", "#287A4B"],
        "Alerts",
    )
    pdf.image(sev_chart, x=22, w=162)
    pdf.ln(3)

    pdf.section_heading("2", "Centralized Alert Analysis")
    alert_rows = [
        [
            a.alert_id,
            a.severity,
            a.source_module,
            a.status,
            a.detected_at.strftime("%Y-%m-%d %H:%M") if a.detected_at else "N/A",
            a.title,
        ]
        for a in alerts[:35]
    ]
    pdf.draw_table(
        headers=["Alert ID", "Severity", "Source", "Status", "Detected At", "Title"],
        rows=alert_rows,
        col_widths=[26, 18, 28, 22, 30, 56],
        empty_msg="No alerts match the selected report filters.",
    )

    # Page 3: Correlation, Incidents, Workflows
    pdf.add_page()
    pdf.section_heading("3", "Alert Correlation Analysis")
    corr_rows = [
        [
            c.correlation_id,
            c.combined_severity,
            str(c.confidence),
            c.reason,
        ]
        for c in corrs[:15]
    ]
    pdf.draw_table(
        headers=["Correlation ID", "Severity", "Confidence", "Correlation Reason"],
        rows=corr_rows,
        col_widths=[34, 22, 24, 100],
        empty_msg="No correlated alert groups currently recorded.",
    )

    pdf.section_heading("4", "Incident Management Summary")
    inc_rows = [
        [
            i.incident_id,
            i.severity,
            i.status,
            i.assigned_to or "Unassigned",
            i.updated_at.strftime("%Y-%m-%d %H:%M") if i.updated_at else "N/A",
            i.title,
        ]
        for i in incidents[:20]
    ]
    pdf.draw_table(
        headers=["Incident ID", "Severity", "Status", "Assignee", "Updated At", "Title"],
        rows=inc_rows,
        col_widths=[26, 18, 24, 24, 28, 60],
        empty_msg="No security incidents currently recorded.",
    )

    pdf.section_heading("5", "Safe Automated Workflows")
    wf_rows = [
        [
            w.name,
            w.trigger_type,
            "Enabled" if w.enabled else "Disabled",
            f"{w.execution_count or 0} runs",
            w.last_executed_at.strftime("%Y-%m-%d %H:%M") if w.last_executed_at else "Never",
            w.action_summary,
        ]
        for w in workflows
    ]
    pdf.draw_table(
        headers=["Workflow", "Trigger", "State", "Executions", "Last Run", "Safe Action Summary"],
        rows=wf_rows,
        col_widths=[34, 22, 18, 20, 28, 58],
        empty_msg="No automated workflow rules configured.",
    )

    pdf.section_heading("6", "Notifications Summary")
    notif_rows = [
        [
            n.severity,
            "Unread" if not n.is_read else "Read",
            n.created_at.strftime("%Y-%m-%d %H:%M") if n.created_at else "N/A",
            n.title,
        ]
        for n in notifications[:12]
    ]
    pdf.draw_table(
        headers=["Severity", "State", "Timestamp", "Notification Summary"],
        rows=notif_rows,
        col_widths=[22, 18, 32, 108],
        empty_msg="No analyst notifications recorded.",
    )

    pdf.section_heading("7", "Gemini AI Triage & Recommendations")
    ai_rows = []
    for rep in ai_reports[:8]:
        summary_txt = "No structured summary"
        if rep.report_json:
            try:
                parsed = json.loads(rep.report_json)
                summary_txt = parsed.get("incident_summary") or parsed.get("executive_summary") or str(parsed)[:90]
            except Exception:
                summary_txt = "Stored AI narrative"
        ai_rows.append([
            rep.session_id or f"#{rep.inference_id}",
            rep.model_used,
            rep.request_status,
            summary_txt,
        ])
    pdf.draw_table(
        headers=["Session", "Gemini Model", "Triage Status", "AI Assessment Summary (Advisory Only)"],
        rows=ai_rows,
        col_widths=[28, 34, 24, 94],
        empty_msg="No Gemini AI triage reports have been generated yet.",
    )
    pdf.body_para(
        "Resolve open Critical and High-severity alerts first, review correlated multi-module event groups, "
        "escalate unlinked high-priority alerts to formal Incidents, and treat Gemini triage summaries strictly as analyst decision support.",
        bold_prefix="Operational Recommendations:",
    )

    return bytes(pdf.output()), report_id


# ═══════════════════════════════════════════════════════════════════════════
# PART C: ENTERPRISE SECURITY POSTURE, INCIDENT & VULNERABILITY PDF REPORTS
# ═══════════════════════════════════════════════════════════════════════════

def generate_posture_enterprise_pdf(db: Session) -> tuple[bytes, str]:
    """Generate an enterprise SentinelX Security Posture & Risk Management PDF."""
    from backend.services.security_posture_service import (
        aggregate_risks,
        build_overview,
        compute_asset_posture,
        generate_recommendations,
    )

    report_id = f"RPT-POS-{uuid.uuid4().hex[:8].upper()}"
    overview = build_overview(db)
    risks, meta = aggregate_risks(db)
    asset_posture = compute_asset_posture(db)
    recs = generate_recommendations(risks, asset_posture)

    total_r = max(overview.total_risks, 1)
    pdf = SentinelXPDF("Security Posture & Risk Management Report", report_id)
    pdf.add_cover_page(
        title="Security Posture & Risk Management Report",
        subtitle="Unified Cross-Module Risk Register, Transparent 0-100 Scoring & Asset Posture Assessment",
        meta_rows=[
            ("Report ID", report_id),
            ("Platform", "SentinelX - Intelligent Cyber Defense Platform"),
            ("Overall Security Score", f"{overview.score.security_score:.1f} / 100 ({overview.score.score_category})"),
            ("Total Deduplicated Risks", f"{overview.total_risks:,} ({overview.open_issues:,} open / {overview.resolved_issues:,} resolved)"),
            ("Assets Registered", f"{len(meta['assets']):,}"),
            ("Generated At", _now_str()),
        ],
        classification="EXECUTIVE - SECURITY POSTURE",
    )

    pdf.add_page()
    pdf.section_heading("1", "Executive Security Summary")
    pdf.kpi_row([
        ("Security Score", f"{overview.score.security_score:.1f}/100", overview.score.score_category),
        ("Total Risks", f"{overview.total_risks:,}", f"{overview.open_issues:,} open issues"),
        ("Critical & High", f"{overview.critical_risks + overview.high_risks:,}", f"Crit: {overview.critical_risks} | High: {overview.high_risks}"),
        ("Registered Assets", f"{len(meta['assets']):,}", f"{len(meta['vulns']):,} CVE findings"),
    ])
    pdf.body_para(overview.score.formula_explanation)
    pdf.body_para(overview.score.coverage_note, bold_prefix="Coverage Note:")

    pdf.section_heading("2", "Risk Distribution")
    dist_rows = [
        ["Critical", f"{overview.critical_risks:,}", f"{(overview.critical_risks / total_r * 100):.1f}%" if overview.total_risks else "0.0%"],
        ["High", f"{overview.high_risks:,}", f"{(overview.high_risks / total_r * 100):.1f}%" if overview.total_risks else "0.0%"],
        ["Medium", f"{overview.medium_risks:,}", f"{(overview.medium_risks / total_r * 100):.1f}%" if overview.total_risks else "0.0%"],
        ["Low", f"{overview.low_risks:,}", f"{(overview.low_risks / total_r * 100):.1f}%" if overview.total_risks else "0.0%"],
    ]
    pdf.draw_table(headers=["Risk Level", "Count", "Percentage"], rows=dist_rows, col_widths=[60, 60, 60])

    posture_chart = _make_bar_chart(
        "Unified Risk Severity Distribution",
        ["Critical", "High", "Medium", "Low"],
        [overview.critical_risks, overview.high_risks, overview.medium_risks, overview.low_risks],
        ["#B42318", "#C65D0B", "#A66B00", "#287A4B"],
        "Risks",
    )
    pdf.image(posture_chart, x=22, w=162)
    pdf.ln(3)

    pdf.section_heading("3", "Module-Wise Security Findings")
    mod_rows = [
        ["Vulnerabilities (CVE)", f"{len(meta['vulns']):,} findings across {len(meta['assets']):,} assets", "Active" if meta["vulns"] else "Clear"],
        ["Incident Management", f"{len(meta['incidents']):,} total incidents", "Active" if meta["incidents"] else "Clear"],
        ["Network & IDS Telemetry", f"{len(meta['ids_alerts']):,} IDS alerts, {len(meta['net_events']):,} network events", "Monitored"],
    ]
    pdf.draw_table(headers=["Module", "Findings", "Status"], rows=mod_rows, col_widths=[55, 90, 35])

    crit_high = [r for r in risks if r.severity in ("Critical", "High") and r.is_open][:20]
    pdf.section_heading("4", f"Active Critical & High Risks ({len(crit_high)})")
    ch_rows = [
        [r.risk_id, r.severity, r.title, r.source_module, r.affected_asset, f"{r.risk_score:.1f}"]
        for r in crit_high
    ]
    pdf.draw_table(
        headers=["Risk ID", "Severity", "Finding", "Source", "Asset", "Score"],
        rows=ch_rows,
        col_widths=[26, 18, 56, 30, 32, 18],
        empty_msg="No active Critical or High risks recorded.",
    )

    pdf.section_heading("5", f"Asset Security Overview ({len(asset_posture)})")
    asset_rows = [
        [
            a.asset_name,
            f"{a.software_name} {a.software_version}",
            f"{a.security_score:.1f}/100",
            a.risk_level,
            str(a.open_vulnerability_count),
            a.exposure,
        ]
        for a in asset_posture[:20]
    ]
    pdf.draw_table(
        headers=["Asset Name", "Software / Version", "Score", "Risk Level", "Open Vulns", "Exposure"],
        rows=asset_rows,
        col_widths=[36, 46, 22, 24, 24, 28],
        empty_msg="No assets registered in inventory.",
    )

    pdf.section_heading("6", f"Recommended Actions ({len(recs)})")
    rec_rows = [[rc.priority, rc.title, rc.recommended_action] for rc in recs]
    pdf.draw_table(
        headers=["Priority", "Recommendation", "Action Detail"],
        rows=rec_rows,
        col_widths=[26, 56, 98],
        empty_msg="No immediate remediation actions triggered from current telemetry.",
    )

    return bytes(pdf.output()), report_id


def generate_incident_enterprise_pdf(db: Session, incident_id: str) -> tuple[bytes | None, str]:
    """Generate an enterprise SentinelX Security Incident Case Report PDF."""
    from backend.services.incident_service import get_incident_detail

    detail = get_incident_detail(db, incident_id)
    if detail is None:
        return None, ""

    report_id = f"RPT-INC-{uuid.uuid4().hex[:8].upper()}"
    pdf = SentinelXPDF(f"Security Incident Report - {detail.incident_id}", report_id)
    pdf.add_cover_page(
        title=f"Security Incident Report: {detail.incident_id}",
        subtitle=detail.title,
        meta_rows=[
            ("Report ID", report_id),
            ("Incident ID", detail.incident_id),
            ("Severity / Status", f"{detail.severity.upper()}  |  {detail.status}"),
            ("Category / Source", f"{detail.category}  |  {detail.source_type} ({detail.source_ref or 'manual'})"),
            ("Assigned Analyst", detail.assigned_to or "Unassigned"),
            ("Created / Updated", f"{detail.created_at.strftime('%Y-%m-%d %H:%M UTC')}  |  {detail.updated_at.strftime('%Y-%m-%d %H:%M UTC')}"),
        ],
        classification="CONFIDENTIAL - INCIDENT RESPONSE",
    )

    pdf.add_page()
    pdf.section_heading("1", "Incident Overview & Description")
    pdf.kpi_row([
        ("Incident ID", detail.incident_id, detail.category),
        ("Severity", detail.severity.upper(), f"Status: {detail.status}"),
        ("Evidence Items", f"{len(detail.evidence)}", "Linked artifacts"),
        ("Timeline Events", f"{len(detail.timeline)}", f"{len(detail.notes)} analyst notes"),
    ])
    pdf.body_para(detail.description, bold_prefix="Description:")
    if detail.resolution_summary:
        pdf.body_para(detail.resolution_summary, bold_prefix="Resolution Summary:")

    pdf.section_heading("2", f"Linked Evidence ({len(detail.evidence)})")
    ev_rows = [[ev.evidence_type, ev.reference_id, ev.summary] for ev in detail.evidence]
    pdf.draw_table(
        headers=["Type", "Reference ID", "Evidence Summary"],
        rows=ev_rows,
        col_widths=[34, 42, 104],
        empty_msg="No linked evidence attached to this incident.",
    )

    pdf.section_heading("3", f"Analyst Notes ({len(detail.notes)})")
    note_rows = [
        [n.author or "Analyst", n.created_at.strftime("%Y-%m-%d %H:%M"), n.content]
        for n in detail.notes
    ]
    pdf.draw_table(
        headers=["Author", "Timestamp", "Note Content"],
        rows=note_rows,
        col_widths=[34, 36, 110],
        empty_msg="No analyst notes recorded.",
    )

    pdf.section_heading("4", f"Investigation Timeline ({len(detail.timeline)})")
    tl_rows = [
        [t.timestamp.strftime("%Y-%m-%d %H:%M:%S"), t.event_type, t.summary]
        for t in detail.timeline
    ]
    pdf.draw_table(
        headers=["Timestamp", "Event Type", "Summary"],
        rows=tl_rows,
        col_widths=[40, 38, 102],
        empty_msg="No timeline events recorded.",
    )

    return bytes(pdf.output()), report_id


def generate_vulnerability_enterprise_pdf(db: Session, scan_id: str | None = None) -> tuple[bytes, str]:
    """Generate an enterprise SentinelX Vulnerability Assessment & CVE Report PDF."""
    report_id = f"RPT-VLN-{uuid.uuid4().hex[:8].upper()}"
    stmt = select(VulnerabilityFinding)
    if scan_id:
        stmt = stmt.where(VulnerabilityFinding.scan_id == scan_id)
    findings = db.scalars(stmt.order_by(VulnerabilityFinding.priority_score.desc())).all()

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        if f.severity in sev_counts:
            sev_counts[f.severity] += 1

    pdf = SentinelXPDF("Vulnerability Assessment & CVE Report", report_id)
    pdf.add_cover_page(
        title="Vulnerability Assessment & CVE Report",
        subtitle="Authorized Asset Inventory, NIST NVD v2 CVE Correlation & CVSS Remediation Prioritization",
        meta_rows=[
            ("Report ID", report_id),
            ("Platform", "SentinelX - Intelligent Cyber Defense Platform"),
            ("Scan Scope", scan_id or "All Recorded Findings"),
            ("Total Findings", f"{len(findings):,}"),
            ("Severity Split", f"Critical: {sev_counts['Critical']} | High: {sev_counts['High']} | Medium: {sev_counts['Medium']} | Low: {sev_counts['Low']}"),
            ("Generated At", _now_str()),
        ],
        classification="CONFIDENTIAL - VULNERABILITY MANAGEMENT",
    )

    pdf.add_page()
    pdf.section_heading("1", "Executive Summary & Severity Breakdown")
    pdf.kpi_row([
        ("Total CVEs", f"{len(findings):,}", scan_id or "All scans"),
        ("Critical", f"{sev_counts['Critical']:,}", "Immediate patching"),
        ("High", f"{sev_counts['High']:,}", "Priority remediation"),
        ("Medium / Low", f"{sev_counts['Medium'] + sev_counts['Low']:,}", f"Med: {sev_counts['Medium']} | Low: {sev_counts['Low']}"),
    ])

    vuln_chart = _make_bar_chart(
        "CVE Findings by Severity",
        ["Critical", "High", "Medium", "Low"],
        [sev_counts["Critical"], sev_counts["High"], sev_counts["Medium"], sev_counts["Low"]],
        ["#B42318", "#C65D0B", "#A66B00", "#287A4B"],
        "Findings",
    )
    pdf.image(vuln_chart, x=22, w=162)
    pdf.ln(3)

    pdf.section_heading("2", f"Prioritized Vulnerability Findings ({len(findings)})")
    v_rows = [
        [
            f.cve_id,
            f.severity,
            f"{f.cvss_score:.1f}" if f.cvss_score is not None else "N/A",
            f.asset_name,
            f"{f.software_name} {f.software_version}",
            f.status,
            f.recommended_fix,
        ]
        for f in findings[:45]
    ]
    pdf.draw_table(
        headers=["CVE ID", "Severity", "CVSS", "Asset", "Software", "Status", "Recommended Fix"],
        rows=v_rows,
        col_widths=[26, 17, 13, 25, 28, 19, 52],
        empty_msg="No vulnerability findings recorded for the selected scope.",
    )

    return bytes(pdf.output()), report_id

"""
KPI reporting: compute platform KPIs and generate saved charts to /reports.
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np
import pandas as pd
import seaborn as sns

REPORTS_DIR = Path(__file__).parent.parent / "reports"
REPORTS_DIR.mkdir(exist_ok=True)

PALETTE = {"Low": "#2ecc71", "Medium": "#f39c12", "High": "#e74c3c", "Critical": "#8e44ad"}
DARK_BG = "#1a1a2e"
CARD_BG = "#16213e"


def _save(fig, name: str):
    path = REPORTS_DIR / name
    fig.savefig(path, dpi=150, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    return path


# ─── KPI Computation ─────────────────────────────────────────────────────────

def compute_kpis(df: pd.DataFrame, ml_results: dict = None, anomaly_summary: dict = None) -> dict:
    total = len(df)
    attacks = int(df["attack_detected"].sum())
    normal = total - attacks

    kpis = {
        "total_sessions": total,
        "attack_sessions": attacks,
        "normal_sessions": normal,
        "attack_rate_pct": round(attacks / total * 100, 2),
        "unusual_time_sessions": int(df["unusual_time_access"].sum()),
        "unusual_time_pct": round(df["unusual_time_access"].mean() * 100, 2),
        "avg_ip_reputation": round(df["ip_reputation_score"].mean(), 4),
        "avg_failed_logins": round(df["failed_logins"].mean(), 3),
        "no_encryption_pct": round((df["encryption_used"] == "None").mean() * 100, 2),
        "icmp_pct": round((df["protocol_type"] == "ICMP").mean() * 100, 2),
    }

    if "risk_score" in df.columns:
        kpis["avg_risk_score"] = round(df["risk_score"].mean(), 2)
        kpis["high_critical_pct"] = round(
            df["risk_tier"].isin(["High", "Critical"]).mean() * 100, 2
        )

    if ml_results:
        best = max(ml_results, key=lambda k: ml_results[k]["roc_auc"])
        kpis["best_model"] = best
        kpis["best_model_auc"] = ml_results[best]["roc_auc"]
        kpis["best_model_f1"] = ml_results[best]["f1_attack"]

    if anomaly_summary:
        kpis.update({f"anomaly_{k}": v for k, v in anomaly_summary.items()})

    with open(REPORTS_DIR / "kpis.json", "w") as f:
        json.dump(kpis, f, indent=2)

    return kpis


# ─── Charts ──────────────────────────────────────────────────────────────────

def plot_attack_distribution(df: pd.DataFrame):
    fig, axes = plt.subplots(1, 2, figsize=(12, 5), facecolor=DARK_BG)
    fig.suptitle("Attack Detection Overview", color="white", fontsize=14, fontweight="bold")

    # Pie chart
    ax = axes[0]
    ax.set_facecolor(CARD_BG)
    counts = df["attack_detected"].value_counts()
    colors = ["#2ecc71", "#e74c3c"]
    wedges, texts, autotexts = ax.pie(
        counts.values, labels=["Normal", "Attack"], colors=colors,
        autopct="%1.1f%%", startangle=90, textprops={"color": "white"}
    )
    for at in autotexts:
        at.set_fontsize(12)
    ax.set_title("Session Distribution", color="white")

    # Bar by protocol
    ax2 = axes[1]
    ax2.set_facecolor(CARD_BG)
    proto_attack = df.groupby("protocol_type")["attack_detected"].agg(["sum", "count"])
    proto_attack["rate"] = proto_attack["sum"] / proto_attack["count"] * 100
    bars = ax2.bar(proto_attack.index, proto_attack["rate"],
                   color=["#3498db", "#e67e22", "#e74c3c"], edgecolor="white", linewidth=0.5)
    for bar, v in zip(bars, proto_attack["rate"]):
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.5,
                 f"{v:.1f}%", ha="center", color="white", fontsize=10)
    ax2.set_title("Attack Rate by Protocol", color="white")
    ax2.set_ylabel("Attack Rate (%)", color="white")
    ax2.tick_params(colors="white")
    ax2.set_facecolor(CARD_BG)
    for spine in ax2.spines.values():
        spine.set_edgecolor("#444")

    return _save(fig, "attack_distribution.png")


def plot_risk_score_distribution(df: pd.DataFrame):
    if "risk_score" not in df.columns:
        return None

    fig, axes = plt.subplots(1, 2, figsize=(13, 5), facecolor=DARK_BG)
    fig.suptitle("Cyber Risk Score Analysis", color="white", fontsize=14, fontweight="bold")

    ax = axes[0]
    ax.set_facecolor(CARD_BG)
    for label, grp in df.groupby("attack_detected"):
        color = "#e74c3c" if label == 1 else "#2ecc71"
        lname = "Attack" if label == 1 else "Normal"
        ax.hist(grp["risk_score"], bins=40, alpha=0.65, color=color, label=lname, edgecolor="none")
    ax.set_title("Risk Score by Attack Label", color="white")
    ax.set_xlabel("Risk Score (0–100)", color="white")
    ax.set_ylabel("Sessions", color="white")
    ax.tick_params(colors="white")
    ax.legend(facecolor=CARD_BG, labelcolor="white")
    for spine in ax.spines.values():
        spine.set_edgecolor("#444")

    ax2 = axes[1]
    ax2.set_facecolor(CARD_BG)
    tier_order = ["Low", "Medium", "High", "Critical"]
    tier_counts = df["risk_tier"].value_counts().reindex(tier_order).fillna(0)
    colors = [PALETTE[t] for t in tier_order]
    bars = ax2.bar(tier_order, tier_counts.values, color=colors, edgecolor="white", linewidth=0.5)
    for bar, v in zip(bars, tier_counts.values):
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 5,
                 f"{int(v):,}", ha="center", color="white", fontsize=10)
    ax2.set_title("Sessions by Risk Tier", color="white")
    ax2.set_ylabel("Count", color="white")
    ax2.tick_params(colors="white")
    for spine in ax2.spines.values():
        spine.set_edgecolor("#444")

    return _save(fig, "risk_score_distribution.png")


def plot_feature_correlations(df: pd.DataFrame):
    num_cols = ["network_packet_size", "login_attempts", "session_duration",
                "ip_reputation_score", "failed_logins", "unusual_time_access", "attack_detected"]
    corr = df[[c for c in num_cols if c in df.columns]].corr()

    fig, ax = plt.subplots(figsize=(9, 7), facecolor=DARK_BG)
    ax.set_facecolor(CARD_BG)
    sns.heatmap(corr, annot=True, fmt=".2f", cmap="coolwarm", center=0,
                linewidths=0.5, ax=ax, cbar_kws={"shrink": 0.8},
                annot_kws={"size": 9, "color": "white"})
    ax.set_title("Feature Correlation Matrix", color="white", fontsize=13)
    ax.tick_params(colors="white", labelsize=9)
    plt.tight_layout()
    return _save(fig, "feature_correlations.png")


def plot_model_comparison(ml_results: dict):
    if not ml_results:
        return None

    names = list(ml_results.keys())
    aucs = [ml_results[n]["roc_auc"] for n in names]
    f1s = [ml_results[n]["f1_attack"] for n in names]
    cv_aucs = [ml_results[n].get("cv_auc_mean", 0) for n in names]

    fig, axes = plt.subplots(1, 2, figsize=(13, 5), facecolor=DARK_BG)
    fig.suptitle("Model Performance Comparison", color="white", fontsize=14, fontweight="bold")

    colors = ["#3498db", "#e67e22", "#9b59b6", "#2ecc71"]

    ax = axes[0]
    ax.set_facecolor(CARD_BG)
    x = np.arange(len(names))
    w = 0.35
    b1 = ax.bar(x - w / 2, aucs, w, label="Test AUC", color=colors, alpha=0.9, edgecolor="white", linewidth=0.5)
    b2 = ax.bar(x + w / 2, cv_aucs, w, label="CV AUC", color=colors, alpha=0.5, edgecolor="white",
                linewidth=0.5, hatch="//")
    for bar, v in zip(b1, aucs):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.005,
                f"{v:.3f}", ha="center", color="white", fontsize=9)
    ax.set_xticks(x)
    ax.set_xticklabels(names, rotation=15, color="white", fontsize=9)
    ax.set_ylim(0.5, 1.02)
    ax.set_title("ROC AUC", color="white")
    ax.set_ylabel("Score", color="white")
    ax.tick_params(colors="white")
    ax.legend(facecolor=CARD_BG, labelcolor="white")
    for spine in ax.spines.values():
        spine.set_edgecolor("#444")

    ax2 = axes[1]
    ax2.set_facecolor(CARD_BG)
    b3 = ax2.bar(names, f1s, color=colors, edgecolor="white", linewidth=0.5)
    for bar, v in zip(b3, f1s):
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.005,
                 f"{v:.3f}", ha="center", color="white", fontsize=9)
    ax2.set_xticklabels(names, rotation=15, color="white", fontsize=9)
    ax2.set_ylim(0.5, 1.02)
    ax2.set_title("F1 Score (Attack Class)", color="white")
    ax2.set_ylabel("Score", color="white")
    ax2.tick_params(colors="white")
    for spine in ax2.spines.values():
        spine.set_edgecolor("#444")

    return _save(fig, "model_comparison.png")


def plot_roc_curves(ml_results: dict):
    if not ml_results:
        return None

    fig, ax = plt.subplots(figsize=(8, 6), facecolor=DARK_BG)
    ax.set_facecolor(CARD_BG)
    colors = ["#3498db", "#e67e22", "#9b59b6", "#2ecc71"]

    for (name, metrics), color in zip(ml_results.items(), colors):
        if "roc_fpr" in metrics and "roc_tpr" in metrics:
            ax.plot(metrics["roc_fpr"], metrics["roc_tpr"], color=color,
                    lw=2, label=f"{name} (AUC={metrics['roc_auc']:.3f})")

    ax.plot([0, 1], [0, 1], "w--", lw=1, alpha=0.5, label="Random")
    ax.set_xlabel("False Positive Rate", color="white")
    ax.set_ylabel("True Positive Rate", color="white")
    ax.set_title("ROC Curves — All Models", color="white", fontsize=13)
    ax.legend(facecolor=CARD_BG, labelcolor="white", fontsize=9)
    ax.tick_params(colors="white")
    for spine in ax.spines.values():
        spine.set_edgecolor("#444")

    return _save(fig, "roc_curves.png")


def plot_kpi_summary(kpis: dict):
    fig, ax = plt.subplots(figsize=(10, 6), facecolor=DARK_BG)
    ax.set_facecolor(DARK_BG)
    ax.axis("off")

    cards = [
        ("Total Sessions", f"{kpis.get('total_sessions', 0):,}", "#3498db"),
        ("Attacks Detected", f"{kpis.get('attack_sessions', 0):,}", "#e74c3c"),
        ("Attack Rate", f"{kpis.get('attack_rate_pct', 0)}%", "#e67e22"),
        ("Avg Risk Score", f"{kpis.get('avg_risk_score', 0):.1f}/100", "#9b59b6"),
        ("High/Critical %", f"{kpis.get('high_critical_pct', 0)}%", "#e74c3c"),
        ("Best Model AUC", f"{kpis.get('best_model_auc', 0):.3f}", "#2ecc71"),
    ]

    cols = 3
    rows = 2
    for i, (label, value, color) in enumerate(cards):
        r, c = divmod(i, cols)
        x = 0.05 + c * 0.33
        y = 0.55 - r * 0.42

        fancy = mpatches.FancyBboxPatch((x, y), 0.28, 0.35,
                                        boxstyle="round,pad=0.02",
                                        facecolor=CARD_BG, edgecolor=color,
                                        linewidth=2, transform=ax.transAxes)
        ax.add_patch(fancy)
        ax.text(x + 0.14, y + 0.23, value, ha="center", va="center",
                transform=ax.transAxes, color=color,
                fontsize=20, fontweight="bold")
        ax.text(x + 0.14, y + 0.08, label, ha="center", va="center",
                transform=ax.transAxes, color="#aaaaaa", fontsize=10)

    ax.set_title("Platform KPI Dashboard", color="white", fontsize=15, fontweight="bold", pad=20)
    return _save(fig, "kpi_summary.png")


def plot_encryption_browser(df: pd.DataFrame):
    fig, axes = plt.subplots(1, 2, figsize=(13, 5), facecolor=DARK_BG)
    fig.suptitle("Encryption & Browser Risk Analysis", color="white", fontsize=14, fontweight="bold")

    ax = axes[0]
    ax.set_facecolor(CARD_BG)
    enc_attack = df.groupby("encryption_used")["attack_detected"].agg(["mean", "count"])
    enc_attack["rate"] = enc_attack["mean"] * 100
    colors_enc = {"AES": "#2ecc71", "DES": "#f39c12", "None": "#e74c3c"}
    bar_colors = [colors_enc.get(e, "#95a5a6") for e in enc_attack.index]
    bars = ax.bar(enc_attack.index, enc_attack["rate"], color=bar_colors, edgecolor="white", linewidth=0.5)
    for bar, v in zip(bars, enc_attack["rate"]):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.5,
                f"{v:.1f}%", ha="center", color="white", fontsize=10)
    ax.set_title("Attack Rate by Encryption", color="white")
    ax.set_ylabel("Attack Rate (%)", color="white")
    ax.tick_params(colors="white")
    for spine in ax.spines.values():
        spine.set_edgecolor("#444")

    ax2 = axes[1]
    ax2.set_facecolor(CARD_BG)
    browser_attack = df.groupby("browser_type")["attack_detected"].agg(["mean", "count"])
    browser_attack["rate"] = browser_attack["mean"] * 100
    browser_attack = browser_attack.sort_values("rate", ascending=True)
    colors_br = ["#e74c3c" if v > 50 else "#3498db" for v in browser_attack["rate"]]
    bars2 = ax2.barh(browser_attack.index, browser_attack["rate"], color=colors_br,
                     edgecolor="white", linewidth=0.5)
    for bar, v in zip(bars2, browser_attack["rate"]):
        ax2.text(v + 0.5, bar.get_y() + bar.get_height() / 2,
                 f"{v:.1f}%", va="center", color="white", fontsize=10)
    ax2.set_title("Attack Rate by Browser", color="white")
    ax2.set_xlabel("Attack Rate (%)", color="white")
    ax2.tick_params(colors="white")
    for spine in ax2.spines.values():
        spine.set_edgecolor("#444")

    return _save(fig, "encryption_browser.png")


def generate_all_reports(df: pd.DataFrame, ml_results: dict = None, anomaly_summary_dict: dict = None):
    print("  Generating KPI summary...")
    kpis = compute_kpis(df, ml_results, anomaly_summary_dict)

    print("  Plotting attack distribution...")
    plot_attack_distribution(df)

    print("  Plotting risk score distribution...")
    plot_risk_score_distribution(df)

    print("  Plotting feature correlations...")
    plot_feature_correlations(df)

    print("  Plotting encryption & browser analysis...")
    plot_encryption_browser(df)

    if ml_results:
        print("  Plotting model comparison...")
        plot_model_comparison(ml_results)
        print("  Plotting ROC curves...")
        plot_roc_curves(ml_results)

    print("  Plotting KPI summary card...")
    plot_kpi_summary(kpis)

    print(f"\n  All reports saved to: {REPORTS_DIR}")
    return kpis

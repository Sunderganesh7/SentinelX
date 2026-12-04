"""
Export all platform data to JSON for the React/ECharts dashboard.
Run: python src/export_data.py
"""

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import roc_curve
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))

from data_pipeline import load_pipeline
from risk_scorer import add_risk_columns

MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"
OUT_DIR = ROOT / "dashboard" / "public" / "data"
OUT_DIR.mkdir(parents=True, exist_ok=True)

RANDOM_STATE = 42


def _safe(val):
    if isinstance(val, (np.integer,)):
        return int(val)
    if isinstance(val, (np.floating,)):
        return round(float(val), 6)
    if isinstance(val, (bool, np.bool_)):
        return bool(val)
    if isinstance(val, np.ndarray):
        return val.tolist()
    return val


def downsample_curve(arr, n=160):
    arr = list(arr)
    if len(arr) <= n:
        return arr
    idx = np.linspace(0, len(arr) - 1, n, dtype=int)
    return [arr[i] for i in idx]


def main():
    print("Loading data pipeline...")
    raw, cleaned, engineered, X, y = load_pipeline()
    scored = add_risk_columns(cleaned)

    # Load anomaly results
    anomaly_path = REPORTS_DIR / "anomaly_results.parquet"
    if anomaly_path.exists():
        anom_df = pd.read_parquet(anomaly_path)
        merged = scored.reset_index(drop=True).join(anom_df.reset_index(drop=True))
    else:
        merged = scored.copy()
        for col in ["iso_anomaly", "lof_anomaly", "consensus_anomaly"]:
            merged[col] = False
        merged["iso_anomaly_score"] = 0.0
        merged["lof_anomaly_score"] = 0.0

    # Load ML metrics
    metrics_path = MODELS_DIR / "metrics_summary.json"
    ml_metrics = {}
    if metrics_path.exists():
        with open(metrics_path) as f:
            ml_metrics = json.load(f)

    # Compute ROC curves
    print("Computing ROC curves from saved models...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=RANDOM_STATE)
    roc_curves = {}
    model_names = ["RandomForest", "XGBoost", "LogisticRegression", "Ensemble"]
    for name in model_names:
        path = MODELS_DIR / f"{name.lower()}_model.pkl"
        if path.exists():
            model = joblib.load(path)
            prob = model.predict_proba(X_test)[:, 1]
            fpr, tpr, _ = roc_curve(y_test, prob)
            roc_curves[name] = {
                "fpr": [round(x, 5) for x in downsample_curve(fpr, 160)],
                "tpr": [round(x, 5) for x in downsample_curve(tpr, 160)],
            }

    # ── KPIs ──────────────────────────────────────────────────────────────
    total = len(scored)
    attacks = int(scored["attack_detected"].sum())
    best_model = max(ml_metrics, key=lambda k: ml_metrics[k]["roc_auc"]) if ml_metrics else "N/A"

    kpis = {
        "totalSessions": total,
        "attackSessions": attacks,
        "normalSessions": total - attacks,
        "attackRatePct": round(attacks / total * 100, 2),
        "avgRiskScore": round(float(scored["risk_score"].mean()), 2),
        "highCriticalPct": round(scored["risk_tier"].isin(["High", "Critical"]).mean() * 100, 2),
        "bestModel": best_model,
        "bestModelAuc": ml_metrics.get(best_model, {}).get("roc_auc", 0),
        "bestModelF1": ml_metrics.get(best_model, {}).get("f1_attack", 0),
        "consensusAnomalies": int(merged["consensus_anomaly"].sum()),
        "unusualTimePct": round(float(scored["unusual_time_access"].mean()) * 100, 2),
        "noEncryptionPct": round((scored["encryption_used"] == "None").mean() * 100, 2),
    }

    # ── Overview ──────────────────────────────────────────────────────────
    proto_stats = []
    for p in scored["protocol_type"].unique():
        s = scored[scored["protocol_type"] == p]
        proto_stats.append({"protocol": p, "total": int(len(s)), "attacks": int(s["attack_detected"].sum()), "rate": round(float(s["attack_detected"].mean()) * 100, 2)})

    tier_order = ["Low", "Medium", "High", "Critical"]
    tier_vc = scored["risk_tier"].value_counts()
    risk_tier_counts = [{"tier": t, "count": int(tier_vc.get(t, 0))} for t in tier_order]

    enc_stats = []
    for e in scored["encryption_used"].unique():
        s = scored[scored["encryption_used"] == e]
        enc_stats.append({"type": e, "total": int(len(s)), "attacks": int(s["attack_detected"].sum()), "rate": round(float(s["attack_detected"].mean()) * 100, 2)})

    browser_stats = []
    for b in scored["browser_type"].unique():
        s = scored[scored["browser_type"] == b]
        browser_stats.append({"browser": b, "total": int(len(s)), "attacks": int(s["attack_detected"].sum()), "rate": round(float(s["attack_detected"].mean()) * 100, 2)})

    bins = np.linspace(0, 100, 41)
    n_hist, _ = np.histogram(scored[scored["attack_detected"] == 0]["risk_score"], bins=bins)
    a_hist, _ = np.histogram(scored[scored["attack_detected"] == 1]["risk_score"], bins=bins)
    risk_histogram = {
        "bins": [round(float((bins[i] + bins[i + 1]) / 2), 1) for i in range(len(bins) - 1)],
        "normal": n_hist.tolist(),
        "attack": a_hist.tolist(),
    }

    # ── Risk Analysis ─────────────────────────────────────────────────────
    sample = scored.sample(min(2000, len(scored)), random_state=42)
    norm_s = sample[sample["attack_detected"] == 0][["ip_reputation_score", "risk_score"]].values
    atk_s = sample[sample["attack_detected"] == 1][["ip_reputation_score", "risk_score"]].values

    num_cols = ["network_packet_size", "login_attempts", "session_duration",
                "ip_reputation_score", "failed_logins", "unusual_time_access",
                "risk_score", "attack_detected"]
    corr_cols = [c for c in num_cols if c in scored.columns]
    corr = scored[corr_cols].corr()
    corr_labels = [c.replace("_", " ").title() for c in corr_cols]
    corr_data = [[j, i, round(float(corr.values[i][j]), 3)] for i in range(len(corr_cols)) for j in range(len(corr_cols))]

    fl_grp = scored.groupby("failed_logins").agg(
        avgRisk=("risk_score", "mean"), count=("risk_score", "count"), attackRate=("attack_detected", "mean")
    ).reset_index()
    risk_by_failed_logins = [
        {"failedLogins": int(r.failed_logins), "avgRisk": round(float(r.avgRisk), 2),
         "count": int(r.count), "attackRate": round(float(r.attackRate) * 100, 2)}
        for r in fl_grp.itertuples()
    ]

    # ── Anomaly ───────────────────────────────────────────────────────────
    iso_only = int(((merged["iso_anomaly"]) & (~merged["lof_anomaly"])).sum())
    lof_only = int(((~merged["iso_anomaly"]) & (merged["lof_anomaly"])).sum())
    consensus = int(merged["consensus_anomaly"].sum())
    neither = int(((~merged["iso_anomaly"]) & (~merged["lof_anomaly"])).sum())

    anom_sample = merged.sample(min(1500, len(merged)), random_state=42)
    anomaly_scatter = [
        {
            "isoScore": round(float(r.iso_anomaly_score), 4),
            "lofScore": round(float(r.lof_anomaly_score), 4),
            "riskScore": round(float(r.risk_score), 2),
            "attack": int(r.attack_detected),
            "consensus": bool(r.consensus_anomaly),
        }
        for r in anom_sample.itertuples()
    ]

    top_cols = ["session_id", "iso_anomaly_score", "lof_anomaly_score", "consensus_anomaly",
                "risk_score", "risk_tier", "attack_detected", "protocol_type", "encryption_used",
                "ip_reputation_score", "failed_logins"]
    avail = [c for c in top_cols if c in merged.columns]
    top_anom = merged.nlargest(50, "iso_anomaly_score")[avail]
    top_anomalies = [{col: _safe(row[col]) for col in avail} for _, row in top_anom.iterrows()]

    # ── Sessions table ────────────────────────────────────────────────────
    table_cols = ["session_id", "risk_score", "risk_tier", "attack_detected", "protocol_type",
                  "encryption_used", "ip_reputation_score", "failed_logins", "unusual_time_access",
                  "network_packet_size", "login_attempts", "session_duration", "browser_type"]
    avail_t = [c for c in table_cols if c in scored.columns]
    sessions_list = [{col: _safe(row[col]) for col in avail_t} for _, row in scored[avail_t].iterrows()]

    # ── Assemble ──────────────────────────────────────────────────────────
    out = {
        "kpis": kpis,
        "overview": {
            "attackDistribution": [
                {"name": "Normal", "value": total - attacks},
                {"name": "Attack", "value": attacks},
            ],
            "protocolStats": proto_stats,
            "riskTierCounts": risk_tier_counts,
            "encryptionStats": enc_stats,
            "browserStats": browser_stats,
            "riskHistogram": risk_histogram,
        },
        "riskAnalysis": {
            "scatterData": {
                "normal": [[round(float(x[0]), 4), round(float(x[1]), 2)] for x in norm_s],
                "attack": [[round(float(x[0]), 4), round(float(x[1]), 2)] for x in atk_s],
            },
            "correlationMatrix": {"labels": corr_labels, "data": corr_data},
            "riskByFailedLogins": risk_by_failed_logins,
            "encryptionStats": enc_stats,
        },
        "mlModels": {"models": ml_metrics, "rocCurves": roc_curves},
        "anomaly": {
            "summary": {
                "isoAnomalies": int(merged["iso_anomaly"].sum()),
                "lofAnomalies": int(merged["lof_anomaly"].sum()),
                "isoOnly": iso_only,
                "lofOnly": lof_only,
                "consensusAnomalies": consensus,
                "neither": neither,
                "attacksInConsensus": int(merged[merged["consensus_anomaly"]]["attack_detected"].sum()),
            },
            "anomalyScatter": anomaly_scatter,
            "topAnomalies": top_anomalies,
        },
        "sessions": sessions_list,
    }

    out_path = OUT_DIR / "platform_data.json"
    with open(out_path, "w") as f:
        json.dump(out, f, separators=(",", ":"), default=str)

    size_mb = out_path.stat().st_size / 1024 / 1024
    print(f"Exported to: {out_path}")
    print(f"File size:   {size_mb:.2f} MB")
    print(f"Sessions:    {len(sessions_list):,}")


if __name__ == "__main__":
    main()

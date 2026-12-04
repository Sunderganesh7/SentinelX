"""
AI-Powered Cyber Risk Intelligence & Threat Detection Platform
Entry point — runs the full pipeline end-to-end.

Usage:
    python main.py            # full pipeline
    python main.py --skip-ml  # skip ML training (uses saved models)
"""

import sys
import time
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))


def banner():
    print("\n" + "=" * 65)
    print("  AI-Powered Cyber Risk Intelligence & Threat Detection")
    print("=" * 65)


def section(title: str):
    print(f"\n{'-'*65}")
    print(f"  {title}")
    print(f"{'-'*65}")


def main():
    skip_ml = "--skip-ml" in sys.argv
    banner()

    # ── 1. Data Pipeline ───────────────────────────────────────────────
    section("1/5  Data Pipeline")
    from data_pipeline import load_pipeline, load_raw, clean
    raw, cleaned, engineered, X, y = load_pipeline()
    print(f"  Sessions loaded:   {len(raw):,}")
    print(f"  Feature columns:   {X.shape[1]}")
    print(f"  Attack rate:       {y.mean():.1%}")
    print(f"  Null enc_used:     {(cleaned['encryption_used']=='None').sum():,} (filled)")

    # ── 2. Risk Scoring ────────────────────────────────────────────────
    section("2/5  Cyber Risk Scoring")
    from risk_scorer import add_risk_columns
    scored = add_risk_columns(cleaned)
    print(f"  Avg risk score:    {scored['risk_score'].mean():.2f}/100")
    print(f"  Risk tier dist:\n{scored['risk_tier'].value_counts().sort_index().to_string()}")

    # ── 3. ML Models ──────────────────────────────────────────────────
    section("3/5  ML Classification")
    ml_results = {}
    if not skip_ml:
        from ml_models import train_and_evaluate
        print(f"  Training 4 models on {X.shape[0]:,} samples...")
        t0 = time.time()
        ml_results, X_test, y_test, pipelines = train_and_evaluate(X, y)
        print(f"  Training completed in {time.time()-t0:.1f}s")
        for name, m in ml_results.items():
            print(f"  {name:<20} AUC={m['roc_auc']}  F1={m['f1_attack']}  CV={m['cv_auc_mean']}±{m['cv_auc_std']}")
    else:
        print("  --skip-ml flag set, loading saved models...")
        try:
            from ml_models import load_best_model
            model, name = load_best_model()
            print(f"  Loaded: {name}")
        except FileNotFoundError:
            print("  No saved models found — run without --skip-ml first.")

    # ── 4. Anomaly Detection ──────────────────────────────────────────
    section("4/5  Anomaly Detection")
    from anomaly_detection import run_all, anomaly_summary
    print("  Running Isolation Forest + LOF...")
    t0 = time.time()
    anomaly_df = run_all(X, contamination=0.10)
    anom_summary = anomaly_summary(anomaly_df, y)
    print(f"  Completed in {time.time()-t0:.1f}s")
    for k, v in anom_summary.items():
        print(f"  {k:<35} {v}")

    # Save anomaly results for dashboard
    anomaly_save_path = ROOT / "reports" / "anomaly_results.parquet"
    anomaly_df.to_parquet(anomaly_save_path, index=False)
    print(f"  Anomaly results saved to: {anomaly_save_path}")

    # ── 5. Reports & KPIs ─────────────────────────────────────────────
    section("5/5  KPI Reports & Charts")
    from kpi_reports import generate_all_reports
    kpis = generate_all_reports(scored, ml_results if ml_results else None, anom_summary)

    # ── Done ──────────────────────────────────────────────────────────
    print("\n" + "=" * 65)
    print("  PLATFORM READY")
    print("=" * 65)
    print(f"\n  Key KPIs:")
    print(f"    Attack rate:          {kpis.get('attack_rate_pct')}%")
    print(f"    Avg risk score:       {kpis.get('avg_risk_score', 'N/A')}/100")
    print(f"    High/Critical sessions: {kpis.get('high_critical_pct')}%")
    if ml_results:
        print(f"    Best model:           {kpis.get('best_model')}  (AUC={kpis.get('best_model_auc')})")
    print(f"    Consensus anomalies:  {anom_summary['consensus_anomalies']:,} ({anom_summary['consensus_anomaly_pct']}%)")
    print(f"\n  Reports saved to:  {ROOT / 'reports'}")
    print(f"  Models saved to:   {ROOT / 'models'}")
    print(f"\n  Launch dashboard:")
    print(f"    streamlit run src/dashboard.py")
    print("=" * 65 + "\n")


if __name__ == "__main__":
    main()

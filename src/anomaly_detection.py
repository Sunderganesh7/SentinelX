"""
Unsupervised anomaly detection: Isolation Forest + Local Outlier Factor.
Flags sessions that are statistically unusual regardless of the supervised label.
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler


def _numeric_features(X: pd.DataFrame) -> pd.DataFrame:
    return X.select_dtypes(include=[np.number]).fillna(0)


def run_isolation_forest(X: pd.DataFrame, contamination: float = 0.10, random_state: int = 42) -> pd.Series:
    """
    Returns a boolean Series: True = anomaly.
    contamination is the expected fraction of anomalies.
    """
    Xn = _numeric_features(X)
    scaler = StandardScaler()
    Xs = scaler.fit_transform(Xn)

    iso = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=random_state,
        n_jobs=-1,
    )
    preds = iso.fit_predict(Xs)  # -1 = anomaly, 1 = normal
    scores = iso.score_samples(Xs)  # lower = more anomalous

    anomaly_flag = pd.Series(preds == -1, index=X.index, name="iso_anomaly")
    anomaly_score = pd.Series(-scores, index=X.index, name="iso_anomaly_score")  # flip so higher = more anomalous
    return anomaly_flag, anomaly_score


def run_lof(X: pd.DataFrame, contamination: float = 0.10, n_neighbors: int = 20) -> pd.Series:
    """
    Returns a boolean Series: True = anomaly.
    LOF is a transductive method — no predict on new data.
    """
    Xn = _numeric_features(X)
    scaler = StandardScaler()
    Xs = scaler.fit_transform(Xn)

    lof = LocalOutlierFactor(
        n_neighbors=n_neighbors,
        contamination=contamination,
        n_jobs=-1,
    )
    preds = lof.fit_predict(Xs)
    scores = lof.negative_outlier_factor_

    anomaly_flag = pd.Series(preds == -1, index=X.index, name="lof_anomaly")
    anomaly_score = pd.Series(-scores, index=X.index, name="lof_anomaly_score")
    return anomaly_flag, anomaly_score


def run_all(X: pd.DataFrame, contamination: float = 0.10) -> pd.DataFrame:
    """Combine both detectors. Returns a DataFrame with anomaly flags and scores."""
    iso_flag, iso_score = run_isolation_forest(X, contamination)
    lof_flag, lof_score = run_lof(X, contamination)

    result = pd.DataFrame({
        "iso_anomaly": iso_flag,
        "iso_anomaly_score": iso_score,
        "lof_anomaly": lof_flag,
        "lof_anomaly_score": lof_score,
    })
    # Consensus anomaly: flagged by BOTH detectors
    result["consensus_anomaly"] = iso_flag & lof_flag
    return result


def anomaly_summary(anomaly_df: pd.DataFrame, y: pd.Series) -> dict:
    total = len(anomaly_df)
    iso_n = anomaly_df["iso_anomaly"].sum()
    lof_n = anomaly_df["lof_anomaly"].sum()
    consensus_n = anomaly_df["consensus_anomaly"].sum()

    # Of consensus anomalies, how many are actual attacks?
    consensus_idx = anomaly_df["consensus_anomaly"]
    attack_in_consensus = y[consensus_idx].sum()

    return {
        "total_sessions": int(total),
        "iso_anomalies": int(iso_n),
        "lof_anomalies": int(lof_n),
        "consensus_anomalies": int(consensus_n),
        "consensus_anomaly_pct": round(consensus_n / total * 100, 2),
        "attacks_in_consensus": int(attack_in_consensus),
        "attack_capture_rate": round(attack_in_consensus / y.sum() * 100, 2) if y.sum() > 0 else 0,
    }


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent))
    from data_pipeline import load_pipeline

    _, _, _, X, y = load_pipeline()
    print("Running anomaly detection...")
    anomaly_df = run_all(X, contamination=0.10)
    summary = anomaly_summary(anomaly_df, y)
    print("\nAnomaly Detection Summary:")
    for k, v in summary.items():
        print(f"  {k}: {v}")

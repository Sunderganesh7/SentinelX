"""
Composite cyber risk scoring engine — produces a 0–100 risk score per session.

Score components (weighted sum, then normalised to 0–100):
  - IP reputation risk   (25%)  : 1 - ip_reputation_score  → higher score = more suspicious IP
  - Failed login rate    (20%)  : failed_logins / login_attempts
  - Login attempts       (15%)  : normalised login_attempts
  - Unusual time access  (15%)  : binary flag (0 or 1)
  - Encryption weakness  (15%)  : AES=0, DES=0.5, None=1
  - Protocol risk        (10%)  : TCP=low, UDP=med, ICMP=high
"""

import pandas as pd
import numpy as np

WEIGHTS = {
    "ip_risk": 0.25,
    "failed_login_rate": 0.20,
    "login_attempts_norm": 0.15,
    "unusual_time": 0.15,
    "encryption_weakness": 0.15,
    "protocol_risk": 0.10,
}

_ENCRYPTION_SCORE = {"AES": 0.0, "DES": 0.5, "None": 1.0}
_PROTOCOL_SCORE = {"TCP": 0.2, "UDP": 0.6, "ICMP": 1.0}


def _normalise(series: pd.Series) -> pd.Series:
    lo, hi = series.min(), series.max()
    if hi == lo:
        return pd.Series(0.0, index=series.index)
    return (series - lo) / (hi - lo)


def compute_risk_scores(df: pd.DataFrame) -> pd.Series:
    """
    Returns a Series of risk scores in [0, 100] aligned with df's index.
    df must be the *cleaned* (not yet engineered) frame from data_pipeline.
    """
    enc = df["encryption_used"].fillna("None").map(_ENCRYPTION_SCORE).fillna(1.0)
    proto = df["protocol_type"].map(_PROTOCOL_SCORE).fillna(0.6)

    failed_rate = df["failed_logins"] / df["login_attempts"].clip(lower=1)
    login_norm = _normalise(df["login_attempts"])

    ip_risk = 1 - df["ip_reputation_score"]

    raw_score = (
        WEIGHTS["ip_risk"] * ip_risk
        + WEIGHTS["failed_login_rate"] * failed_rate
        + WEIGHTS["login_attempts_norm"] * login_norm
        + WEIGHTS["unusual_time"] * df["unusual_time_access"]
        + WEIGHTS["encryption_weakness"] * enc
        + WEIGHTS["protocol_risk"] * proto
    )

    score_100 = (raw_score * 100).clip(0, 100)
    return score_100.rename("risk_score")


def classify_risk(score: pd.Series) -> pd.Series:
    """Map numeric score to categorical risk tier."""
    bins = [0, 25, 50, 75, 100]
    labels = ["Low", "Medium", "High", "Critical"]
    return pd.cut(score, bins=bins, labels=labels, include_lowest=True).rename("risk_tier")


def add_risk_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["risk_score"] = compute_risk_scores(df)
    df["risk_tier"] = classify_risk(df["risk_score"])
    return df


if __name__ == "__main__":
    from data_pipeline import load_raw, clean

    raw = load_raw()
    cleaned = clean(raw)
    scored = add_risk_columns(cleaned)
    print(scored[["session_id", "risk_score", "risk_tier", "attack_detected"]].head(10).to_string(index=False))
    print("\nRisk tier distribution:")
    print(scored["risk_tier"].value_counts().sort_index())

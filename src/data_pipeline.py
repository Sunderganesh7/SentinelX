"""
Data pipeline: loading, cleaning, feature engineering for cyber risk platform.
"""

import pandas as pd
import numpy as np
from pathlib import Path

DATA_PATH = Path(__file__).parent.parent / "Data" / "cybersecurity_intrusion_data.csv"

PROTOCOL_RISK = {"TCP": 1, "UDP": 2, "ICMP": 3}
ENCRYPTION_RISK = {"AES": 0, "DES": 1, "None": 2}
BROWSER_RISK = {"Chrome": 0, "Firefox": 0, "Edge": 0, "Safari": 0, "Unknown": 2}


def load_raw() -> pd.DataFrame:
    return pd.read_csv(DATA_PATH)


def clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["encryption_used"] = df["encryption_used"].fillna("None")
    return df


def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()

    # Encode categoricals
    df["protocol_risk"] = df["protocol_type"].map(PROTOCOL_RISK).fillna(1)
    df["encryption_risk"] = df["encryption_used"].map(ENCRYPTION_RISK).fillna(2)
    df["browser_risk"] = df["browser_type"].map(BROWSER_RISK).fillna(1)

    # Derived signals
    df["login_failure_rate"] = df["failed_logins"] / df["login_attempts"].clip(lower=1)
    df["packets_per_second"] = df["network_packet_size"] / df["session_duration"].clip(lower=0.1)
    df["ip_risk_inverted"] = 1 - df["ip_reputation_score"]  # higher score = lower risk

    # One-hot encode remaining categoricals for ML
    df = pd.get_dummies(df, columns=["protocol_type", "encryption_used", "browser_type"], drop_first=False)

    return df


def get_feature_matrix(df: pd.DataFrame):
    drop_cols = ["session_id", "attack_detected"]
    feature_cols = [c for c in df.columns if c not in drop_cols]
    X = df[feature_cols].select_dtypes(include=[np.number])
    y = df["attack_detected"]
    return X, y


def load_pipeline():
    """Full pipeline: load → clean → engineer → split features/target."""
    raw = load_raw()
    cleaned = clean(raw)
    engineered = engineer_features(cleaned)
    X, y = get_feature_matrix(engineered)
    return raw, cleaned, engineered, X, y


if __name__ == "__main__":
    raw, cleaned, engineered, X, y = load_pipeline()
    print(f"Raw shape:        {raw.shape}")
    print(f"Engineered shape: {engineered.shape}")
    print(f"Feature matrix:   {X.shape}")
    print(f"Attack rate:      {y.mean():.1%}")
    print(f"\nFeature columns:\n{list(X.columns)}")

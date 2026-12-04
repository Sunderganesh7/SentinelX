"""
ML classification pipeline: Random Forest, XGBoost, Logistic Regression + Ensemble.
Saves trained models to /models. Returns evaluation metrics.
"""

import json
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
    roc_curve,
    average_precision_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")

MODELS_DIR = Path(__file__).parent.parent / "models"
MODELS_DIR.mkdir(exist_ok=True)

RANDOM_STATE = 42


def _build_pipelines():
    rf = Pipeline([
        ("clf", RandomForestClassifier(
            n_estimators=200, max_depth=12, min_samples_leaf=5,
            class_weight="balanced", random_state=RANDOM_STATE, n_jobs=-1
        ))
    ])

    xgb = Pipeline([
        ("clf", XGBClassifier(
            n_estimators=200, max_depth=6, learning_rate=0.05,
            subsample=0.8, colsample_bytree=0.8,
            scale_pos_weight=1, eval_metric="logloss",
            random_state=RANDOM_STATE, verbosity=0
        ))
    ])

    lr = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(
            max_iter=1000, C=1.0, class_weight="balanced",
            random_state=RANDOM_STATE
        ))
    ])

    ensemble = VotingClassifier(
        estimators=[("rf", rf), ("xgb", xgb), ("lr", lr)],
        voting="soft", n_jobs=-1
    )

    return {"RandomForest": rf, "XGBoost": xgb, "LogisticRegression": lr, "Ensemble": ensemble}


def evaluate(model, X_test, y_test, name: str) -> dict:
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    report = classification_report(y_test, y_pred, output_dict=True)
    cm = confusion_matrix(y_test, y_pred)
    auc = roc_auc_score(y_test, y_prob)
    ap = average_precision_score(y_test, y_prob)
    fpr, tpr, _ = roc_curve(y_test, y_prob)

    return {
        "name": name,
        "roc_auc": round(auc, 4),
        "avg_precision": round(ap, 4),
        "accuracy": round(report["accuracy"], 4),
        "precision_attack": round(report["1"]["precision"], 4),
        "recall_attack": round(report["1"]["recall"], 4),
        "f1_attack": round(report["1"]["f1-score"], 4),
        "confusion_matrix": cm.tolist(),
        "roc_fpr": fpr.tolist(),
        "roc_tpr": tpr.tolist(),
    }


def train_and_evaluate(X: pd.DataFrame, y: pd.Series, cv_folds: int = 5) -> dict:
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=RANDOM_STATE
    )

    pipelines = _build_pipelines()
    results = {}
    cv = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=RANDOM_STATE)

    for name, model in pipelines.items():
        print(f"  Training {name}...")
        model.fit(X_train, y_train)

        # Cross-validation AUC on training set
        cv_scores = cross_val_score(model, X_train, y_train, cv=cv, scoring="roc_auc", n_jobs=-1)

        metrics = evaluate(model, X_test, y_test, name)
        metrics["cv_auc_mean"] = round(cv_scores.mean(), 4)
        metrics["cv_auc_std"] = round(cv_scores.std(), 4)
        results[name] = metrics

        # Save model
        joblib.dump(model, MODELS_DIR / f"{name.lower()}_model.pkl")

    # Save metrics summary
    summary = {k: {kk: vv for kk, vv in v.items() if kk not in ("roc_fpr", "roc_tpr", "confusion_matrix")}
               for k, v in results.items()}
    with open(MODELS_DIR / "metrics_summary.json", "w") as f:
        json.dump(summary, f, indent=2)

    # Save best model flag
    best = max(results, key=lambda k: results[k]["roc_auc"])
    with open(MODELS_DIR / "best_model.txt", "w") as f:
        f.write(best)

    print(f"\n  Best model: {best} (AUC={results[best]['roc_auc']})")
    return results, X_test, y_test, pipelines


def load_best_model():
    best_name = (MODELS_DIR / "best_model.txt").read_text().strip()
    model = joblib.load(MODELS_DIR / f"{best_name.lower()}_model.pkl")
    return model, best_name


if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).parent))
    from data_pipeline import load_pipeline

    _, _, _, X, y = load_pipeline()
    print(f"Training on {X.shape[0]} samples with {X.shape[1]} features...")
    results, X_test, y_test, pipelines = train_and_evaluate(X, y)
    for name, m in results.items():
        print(f"\n{name}: AUC={m['roc_auc']} | F1={m['f1_attack']} | CV-AUC={m['cv_auc_mean']}±{m['cv_auc_std']}")

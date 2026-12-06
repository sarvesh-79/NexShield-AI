"""Train and select the URL phishing detection pipeline for NexShield AI.

Uses PhishFusion domain-disjoint train/val splits (never touches test.parquet).
Combines character n-gram TF-IDF (3-5) with scaled URL lexical/structural features.
Compares LogisticRegression (multiple C values) and SGDClassifier on val.parquet.
Saves the best trained pipeline to models/url_model.joblib.
"""

import json
import time
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from src.url_features import UrlLexicalTransformer, UrlSchemeStripper

ROOT = Path(__file__).resolve().parent.parent
PROC_URLS_DIR = ROOT / "data" / "processed" / "urls"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "data" / "reports"


def build_feature_union() -> FeatureUnion:
    """Create the URL preprocessing FeatureUnion (char TF-IDF + scaled lexical features)."""
    return FeatureUnion(
        transformer_list=[
            (
                "char_tfidf",
                Pipeline(
                    steps=[
                        ("strip_scheme", UrlSchemeStripper()),
                        (
                            "tfidf",
                            TfidfVectorizer(
                                analyzer="char",
                                ngram_range=(3, 5),
                                min_df=3,
                                max_features=100_000,
                                sublinear_tf=True,
                                dtype=np.float32,
                            ),
                        ),
                    ]
                ),
            ),
            (
                "lexical",
                Pipeline(
                    steps=[
                        ("extract", UrlLexicalTransformer()),
                        ("scale", StandardScaler()),
                    ]
                ),
            ),
        ]
    )


def evaluate_binary(y_true, y_pred, y_score) -> dict:
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_score)), 4),
    }


def main() -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    train_df = pd.read_parquet(PROC_URLS_DIR / "train.parquet")
    val_df = pd.read_parquet(PROC_URLS_DIR / "val.parquet")

    X_train, y_train = train_df["url"].tolist(), train_df["phishing"].to_numpy()
    X_val, y_val = val_df["url"].tolist(), val_df["phishing"].to_numpy()

    print(f"Loaded train={len(X_train):,}, val={len(X_val):,}", flush=True)

    # Fit feature union once on train for fast candidate comparison, then build final Pipeline
    t0 = time.time()
    features = build_feature_union()
    X_train_vec = features.fit_transform(X_train)
    X_val_vec = features.transform(X_val)
    print(f"Feature extraction complete in {time.time() - t0:.1f}s, shape={X_train_vec.shape}", flush=True)

    candidates = [
        ("logreg_c0.5", LogisticRegression(C=0.5, max_iter=1000, solver="lbfgs")),
        ("logreg_c1.0", LogisticRegression(C=1.0, max_iter=1000, solver="lbfgs")),
        ("logreg_c2.0", LogisticRegression(C=2.0, max_iter=1000, solver="lbfgs")),
        ("sgd_logloss_a1e-5", SGDClassifier(loss="log_loss", alpha=1e-5, max_iter=1000, random_state=42)),
    ]

    results = []
    best_name = None
    best_clf = None
    best_auc = -1.0

    for name, clf in candidates:
        t1 = time.time()
        clf.fit(X_train_vec, y_train)
        val_pred = clf.predict(X_val_vec)
        val_score = clf.predict_proba(X_val_vec)[:, 1]
        metrics = evaluate_binary(y_val, val_pred, val_score)
        metrics["model_name"] = name
        metrics["train_seconds"] = round(time.time() - t1, 2)
        results.append(metrics)
        print(f"  {name}: val_acc={metrics['accuracy']}, val_f1={metrics['f1']}, val_auc={metrics['roc_auc']} ({metrics['train_seconds']}s)", flush=True)

        if metrics["roc_auc"] > best_auc:
            best_auc = metrics["roc_auc"]
            best_name = name
            best_clf = clf

    # Assemble end-to-end Pipeline with fitted features and best classifier
    final_pipeline = Pipeline(
        steps=[
            ("features", features),
            ("classifier", best_clf),
        ]
    )

    model_path = MODELS_DIR / "url_model.joblib"
    joblib.dump(final_pipeline, model_path, compress=3)
    size_mb = model_path.stat().st_size / (1024 * 1024)
    print(f"\nSaved best URL model ({best_name}) to {model_path} ({size_mb:.2f} MB)", flush=True)

    summary = {
        "selected_model": best_name,
        "model_path": "models/url_model.joblib",
        "model_size_mb": round(size_mb, 2),
        "feature_shape": [int(X_train_vec.shape[0]), int(X_train_vec.shape[1])],
        "validation_candidates": results,
    }
    with open(REPORTS_DIR / "url_val_comparison.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)


if __name__ == "__main__":
    main()

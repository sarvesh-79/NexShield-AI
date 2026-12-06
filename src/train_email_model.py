"""Train and select the Email phishing detection pipeline for NexShield AI.

Uses deduplicated train/val splits (never touches test.parquet).
Compares LogisticRegression (multiple C values), SGDClassifier, and ComplementNB
on word (1, 2)-gram TF-IDF over masked email bodies.
Saves the best trained pipeline to models/email_model.joblib.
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
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parent.parent
PROC_EMAILS_DIR = ROOT / "data" / "processed" / "emails"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "data" / "reports"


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

    train_df = pd.read_parquet(PROC_EMAILS_DIR / "train.parquet")
    val_df = pd.read_parquet(PROC_EMAILS_DIR / "val.parquet")

    X_train = train_df["masked_body"].tolist()
    y_train = train_df["label"].to_numpy()
    X_val = val_df["masked_body"].tolist()
    y_val = val_df["label"].to_numpy()

    print(f"Loaded email train={len(X_train):,}, val={len(X_val):,}", flush=True)

    t0 = time.time()
    tfidf = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=3,
        max_df=0.95,
        max_features=120_000,
        sublinear_tf=True,
        stop_words="english",
        dtype=np.float32,
    )
    X_train_vec = tfidf.fit_transform(X_train)
    X_val_vec = tfidf.transform(X_val)
    print(f"TF-IDF complete in {time.time() - t0:.1f}s, shape={X_train_vec.shape}", flush=True)

    candidates = [
        ("logreg_c0.5", LogisticRegression(C=0.5, max_iter=1000, solver="lbfgs")),
        ("logreg_c1.0", LogisticRegression(C=1.0, max_iter=1000, solver="lbfgs")),
        ("logreg_c2.0", LogisticRegression(C=2.0, max_iter=1000, solver="lbfgs")),
        ("sgd_logloss_a1e-5", SGDClassifier(loss="log_loss", alpha=1e-5, max_iter=1000, random_state=42)),
        ("complement_nb_a0.5", ComplementNB(alpha=0.5)),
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

    final_pipeline = Pipeline(
        steps=[
            ("tfidf", tfidf),
            ("classifier", best_clf),
        ]
    )

    model_path = MODELS_DIR / "email_model.joblib"
    joblib.dump(final_pipeline, model_path, compress=3)
    size_mb = model_path.stat().st_size / (1024 * 1024)
    print(f"\nSaved best Email model ({best_name}) to {model_path} ({size_mb:.2f} MB)", flush=True)

    summary = {
        "selected_model": best_name,
        "model_path": "models/email_model.joblib",
        "model_size_mb": round(size_mb, 2),
        "feature_shape": [int(X_train_vec.shape[0]), int(X_train_vec.shape[1])],
        "validation_candidates": results,
    }
    with open(REPORTS_DIR / "email_val_comparison.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)


if __name__ == "__main__":
    main()

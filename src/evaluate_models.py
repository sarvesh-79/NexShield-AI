"""Evaluate trained URL and Email phishing models for NexShield AI.

Computes Accuracy, Precision, Recall, F1-score, ROC-AUC, Confusion Matrix,
and Classification Report on held-out test sets and external datasets.
Saves JSON results and confusion matrix plots to data/reports/.
"""

import argparse
import json
from pathlib import Path
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

ROOT = Path(__file__).resolve().parent.parent
PROC_URLS_DIR = ROOT / "data" / "processed" / "urls"
PROC_EMAILS_DIR = ROOT / "data" / "processed" / "emails"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "data" / "reports"


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray) -> dict:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]
    dist = {str(k): int(v) for k, v in pd.Series(y_true).value_counts().items()}
    return {
        "n_samples": int(len(y_true)),
        "class_distribution": dist,
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_score)), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "classification_report": classification_report(
            y_true, y_pred, target_names=["Legitimate (0)", "Phishing (1)"], digits=4
        ),
    }


def save_cm_plot(cm_dict: dict, title: str, out_path: Path) -> None:
    arr = np.array([[cm_dict["tn"], cm_dict["fp"]], [cm_dict["fn"], cm_dict["tp"]]])
    fig, ax = plt.subplots(figsize=(5, 4))
    sns.heatmap(
        arr,
        annot=True,
        fmt=",d",
        cmap="Blues",
        xticklabels=["Pred Legitimate", "Pred Phishing"],
        yticklabels=["True Legitimate", "True Phishing"],
        ax=ax,
    )
    ax.set_title(title)
    plt.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def evaluate_url() -> None:
    model_path = MODELS_DIR / "url_model.joblib"
    if not model_path.exists():
        print("[SKIP] url_model.joblib not found.")
        return

    model = joblib.load(model_path)
    results = {}

    # 1. PhishFusion internal domain-disjoint test set
    test_df = pd.read_parquet(PROC_URLS_DIR / "test.parquet")
    y_true = test_df["phishing"].to_numpy()
    y_score = model.predict_proba(test_df["url"].tolist())[:, 1]
    y_pred = (y_score >= 0.5).astype(int)
    results["phishfusion_test"] = compute_metrics(y_true, y_pred, y_score)
    save_cm_plot(
        results["phishfusion_test"]["confusion_matrix"],
        "URL Model - PhishFusion Test (Domain-Disjoint)",
        REPORTS_DIR / "url_confusion_matrix.png",
    )
    print(f"[URL] PhishFusion Test: acc={results['phishfusion_test']['accuracy']}, f1={results['phishfusion_test']['f1']}, auc={results['phishfusion_test']['roc_auc']}")

    # 2. External datasets (full & domain-disjoint subsets)
    for ext_name in ["ebbu2017", "phishstorm", "phishtank"]:
        ext_path = PROC_URLS_DIR / f"external_{ext_name}.parquet"
        if not ext_path.exists():
            continue
        ext_df = pd.read_parquet(ext_path)
        y_ext = ext_df["phishing"].to_numpy()
        s_ext = model.predict_proba(ext_df["url"].tolist())[:, 1]
        p_ext = (s_ext >= 0.5).astype(int)
        results[f"{ext_name}_full"] = compute_metrics(y_ext, p_ext, s_ext)
        print(f"[URL] {ext_name} (full): acc={results[f'{ext_name}_full']['accuracy']}, f1={results[f'{ext_name}_full']['f1']}, auc={results[f'{ext_name}_full']['roc_auc']}")

        disjoint_df = ext_df[~ext_df["overlap_with_phishfusion_domain"]]
        if len(disjoint_df) > 0 and disjoint_df["phishing"].nunique() == 2:
            y_dis = disjoint_df["phishing"].to_numpy()
            s_dis = model.predict_proba(disjoint_df["url"].tolist())[:, 1]
            p_dis = (s_dis >= 0.5).astype(int)
            results[f"{ext_name}_domain_disjoint"] = compute_metrics(y_dis, p_dis, s_dis)
            print(f"[URL] {ext_name} (domain-disjoint, n={len(disjoint_df):,}): acc={results[f'{ext_name}_domain_disjoint']['accuracy']}, f1={results[f'{ext_name}_domain_disjoint']['f1']}, auc={results[f'{ext_name}_domain_disjoint']['roc_auc']}")

    out_path = REPORTS_DIR / "url_eval_results.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"Saved URL evaluation results to {out_path}")


def evaluate_email() -> None:
    model_path = MODELS_DIR / "email_model.joblib"
    if not model_path.exists():
        print("[SKIP] email_model.joblib not found.")
        return

    model = joblib.load(model_path)
    results = {}

    test_df = pd.read_parquet(PROC_EMAILS_DIR / "test.parquet")
    y_true = test_df["label"].to_numpy()
    y_score = model.predict_proba(test_df["masked_body"].tolist())[:, 1]
    y_pred = (y_score >= 0.5).astype(int)
    results["internal_test"] = compute_metrics(y_true, y_pred, y_score)
    save_cm_plot(
        results["internal_test"]["confusion_matrix"],
        "Email Model - Internal Test",
        REPORTS_DIR / "email_confusion_matrix.png",
    )
    print(f"[EMAIL] Internal Test: acc={results['internal_test']['accuracy']}, f1={results['internal_test']['f1']}, auc={results['internal_test']['roc_auc']}")

    ext_path = PROC_EMAILS_DIR / "external_eval.parquet"
    if ext_path.exists():
        ext_df = pd.read_parquet(ext_path)
        y_ext = ext_df["label"].to_numpy()
        s_ext = model.predict_proba(ext_df["masked_body"].tolist())[:, 1]
        p_ext = (s_ext >= 0.5).astype(int)
        results["external_full"] = compute_metrics(y_ext, p_ext, s_ext)
        print(f"[EMAIL] External (full): acc={results['external_full']['accuracy']}, f1={results['external_full']['f1']}, auc={results['external_full']['roc_auc']}")

        if "overlap_with_primary" in ext_df.columns:
            disjoint_df = ext_df[~ext_df["overlap_with_primary"]]
            if len(disjoint_df) > 0 and disjoint_df["label"].nunique() == 2:
                y_dis = disjoint_df["label"].to_numpy()
                s_dis = model.predict_proba(disjoint_df["masked_body"].tolist())[:, 1]
                p_dis = (s_dis >= 0.5).astype(int)
                results["external_dedup_disjoint"] = compute_metrics(y_dis, p_dis, s_dis)
                print(f"[EMAIL] External (disjoint, n={len(disjoint_df):,}): acc={results['external_dedup_disjoint']['accuracy']}, f1={results['external_dedup_disjoint']['f1']}, auc={results['external_dedup_disjoint']['roc_auc']}")

    out_path = REPORTS_DIR / "email_eval_results.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"Saved Email evaluation results to {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", choices=["url", "email", "all"], default="all")
    args = parser.parse_args()

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if args.target in ("url", "all"):
        evaluate_url()
    if args.target in ("email", "all"):
        evaluate_email()


if __name__ == "__main__":
    main()

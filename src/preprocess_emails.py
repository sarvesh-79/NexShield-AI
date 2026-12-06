"""Preprocess email datasets, mask URLs/emails/IPs consistently, audit overlap, and split for NexShield AI.

Both Manar-ibr (Zenodo 17314806) and MeAJOR (Zenodo 18471483) are cleaned and masked
with identical placeholders (__URL__, __EMAIL__, __IP__) before comparing them.

Primary training/val/test dataset: Manar-ibr (70/15/15 stratified, deduplicated).
External evaluation dataset: MeAJOR (with overlap_with_primary flag for leak-free evaluation).
"""

import hashlib
import json
from pathlib import Path
import pandas as pd
from sklearn.model_selection import train_test_split

from src.email_features import canonical_dedup_key, mask_and_clean_email

ROOT = Path(__file__).resolve().parent.parent
RAW_EMAILS_DIR = ROOT / "data" / "raw" / "emails"
PROC_EMAILS_DIR = ROOT / "data" / "processed" / "emails"
REPORTS_DIR = ROOT / "data" / "reports"


def hash_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()


def clean_email_df(df: pd.DataFrame, dataset_name: str, keep_source_col: bool = False) -> tuple[pd.DataFrame, dict]:
    """Clean, mask, remove label conflicts, and deduplicate an email dataframe."""
    raw_rows = len(df)
    cols = ["body", "label"] + (["source"] if keep_source_col and "source" in df.columns else [])
    df = df[cols].copy()

    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df[df["label"].isin([0, 1])].copy()
    df["label"] = df["label"].astype(int)

    df = df[df["body"].notna()].copy()
    df["masked_body"] = df["body"].astype(str).map(mask_and_clean_email)
    df = df[df["masked_body"] != ""].copy()
    after_valid = len(df)

    df["text_hash"] = df["masked_body"].map(lambda x: hash_text(canonical_dedup_key(x)))

    # Identify conflicting labels for identical masked text
    label_nunique = df.groupby("text_hash")["label"].nunique()
    conflicting_hashes = set(label_nunique[label_nunique > 1].index)
    n_conflicting_hashes = len(conflicting_hashes)
    if n_conflicting_hashes > 0:
        df = df[~df["text_hash"].isin(conflicting_hashes)].copy()
    after_conflicts = len(df)

    # Deduplicate by masked text hash
    df = df.drop_duplicates(subset=["text_hash"]).reset_index(drop=True)
    after_dedup = len(df)

    out_cols = ["masked_body", "label", "text_hash"] + (["source"] if keep_source_col and "source" in df.columns else [])
    df = df[out_cols].copy()
    df["dataset"] = dataset_name

    stats = {
        "dataset": dataset_name,
        "raw_rows": int(raw_rows),
        "after_valid_filter": int(after_valid),
        "conflicting_text_hashes_removed": int(n_conflicting_hashes),
        "rows_removed_due_to_conflicts": int(after_valid - after_conflicts),
        "exact_masked_duplicates_removed": int(after_conflicts - after_dedup),
        "final_unique_rows": int(after_dedup),
        "class_distribution": {str(k): int(v) for k, v in df["label"].value_counts().items()},
    }
    return df, stats


def main() -> None:
    PROC_EMAILS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading and cleaning Manar-ibr dataset...", flush=True)
    manar_raw = pd.read_csv(RAW_EMAILS_DIR / "manar_merged_dataset.csv")
    manar_clean, manar_stats = clean_email_df(manar_raw, "Manar-ibr", keep_source_col=False)
    del manar_raw

    print("Loading and cleaning MeAJOR dataset...", flush=True)
    meajor_raw = pd.read_parquet(RAW_EMAILS_DIR / "meajor_cleaned_preprocessed.parquet.gzip")
    meajor_clean, meajor_stats = clean_email_df(meajor_raw, "MeAJOR", keep_source_col=True)
    del meajor_raw

    # Compare overlap after identical masking
    manar_map = dict(zip(manar_clean["text_hash"], manar_clean["label"]))
    meajor_clean["overlap_with_primary"] = meajor_clean["text_hash"].isin(manar_map)
    overlap_df = meajor_clean[meajor_clean["overlap_with_primary"]]
    n_overlap = int(len(overlap_df))
    if n_overlap > 0:
        agree = int((overlap_df["label"] == overlap_df["text_hash"].map(manar_map)).sum())
        disagree = n_overlap - agree
    else:
        agree, disagree = 0, 0

    comparison = {
        "overlap_unique_masked_emails": n_overlap,
        "overlap_label_agreement": agree,
        "overlap_label_conflict": disagree,
        "meajor_non_overlapping_rows": int(len(meajor_clean) - n_overlap),
        "decision": (
            "Use Manar-ibr (9 corpora) as primary train/val/test (70/15/15 deduplicated) "
            "and MeAJOR (trec5/trec6/trec7) as external evaluation with overlap tracking, "
            "avoiding cross-corpus leakage from blind merging."
        ),
    }
    print(f"Manar-ibr clean={len(manar_clean):,}, MeAJOR clean={len(meajor_clean):,}", flush=True)
    print(f"Cross-dataset masked overlap={n_overlap:,} (agree={agree:,}, conflict={disagree:,})", flush=True)

    # 70 / 15 / 15 stratified split on deduplicated Manar-ibr
    train_df, temp_df = train_test_split(
        manar_clean, test_size=0.30, stratify=manar_clean["label"], random_state=42
    )
    val_df, test_df = train_test_split(
        temp_df, test_size=0.50, stratify=temp_df["label"], random_state=42
    )

    train_df = train_df.reset_index(drop=True)
    val_df = val_df.reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)

    # Verify zero hash overlap across splits
    assert len(set(train_df["text_hash"]) & set(val_df["text_hash"])) == 0
    assert len(set(train_df["text_hash"]) & set(test_df["text_hash"])) == 0
    assert len(set(val_df["text_hash"]) & set(test_df["text_hash"])) == 0

    train_df.to_parquet(PROC_EMAILS_DIR / "train.parquet", index=False)
    val_df.to_parquet(PROC_EMAILS_DIR / "val.parquet", index=False)
    test_df.to_parquet(PROC_EMAILS_DIR / "test.parquet", index=False)
    meajor_clean.to_parquet(PROC_EMAILS_DIR / "external_eval.parquet", index=False)

    manar_stats["splits"] = {
        "train": {"rows": len(train_df), "dist": {str(k): int(v) for k, v in train_df["label"].value_counts().items()}},
        "val": {"rows": len(val_df), "dist": {str(k): int(v) for k, v in val_df["label"].value_counts().items()}},
        "test": {"rows": len(test_df), "dist": {str(k): int(v) for k, v in test_df["label"].value_counts().items()}},
    }

    summary = {
        "manar_ibr": manar_stats,
        "meajor": meajor_stats,
        "cross_dataset_comparison": comparison,
    }
    stats_path = REPORTS_DIR / "email_preprocessing_stats.json"
    with open(stats_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"Saved email preprocessing stats to {stats_path}", flush=True)


if __name__ == "__main__":
    main()

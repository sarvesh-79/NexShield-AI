"""Preprocess URL datasets and create leak-free domain-disjoint splits for NexShield AI.

Primary training dataset: PhishFusion.csv (split ~70% train / 15% val / 15% test by registered domain).
External evaluation datasets: ebbu2017.csv, phishstorm.csv, PhishTank.csv.
merged.csv is NOT used for training or evaluation.

Uses tldextract with offline PSL (suffix_list_urls=()) so no network calls are made.
Never visits or opens any URLs.
"""

import json
from pathlib import Path
import numpy as np
import pandas as pd
import tldextract
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parent.parent
RAW_URLS_DIR = ROOT / "data" / "raw" / "urls"
PROC_URLS_DIR = ROOT / "data" / "processed" / "urls"
REPORTS_DIR = ROOT / "data" / "reports"

# Offline-only tldextract extractor (uses bundled Public Suffix List snapshot)
EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def extract_registered_domain(url: str) -> str:
    """Extract registered domain (e.g. example.com) or fallback to host/netloc."""
    ext = EXTRACTOR(url)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    if ext.domain:
        return ext.domain.lower()
    return url.split("/")[0].lower()


def clean_url_df(df: pd.DataFrame, source_name: str) -> tuple[pd.DataFrame, dict]:
    """Clean a raw URL dataframe, removing nulls, empties, duplicates, and conflicting labels."""
    raw_rows = len(df)
    df = df[["url", "phishing"]].copy()

    # Drop missing / non-string / empty URLs
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].notna() & (df["url"] != "") & (df["url"].str.lower() != "nan")]
    df["phishing"] = pd.to_numeric(df["phishing"], errors="coerce")
    df = df[df["phishing"].isin([0, 1])].copy()
    df["phishing"] = df["phishing"].astype(int)
    after_valid = len(df)

    # Identify conflicting labels for the exact same URL
    label_counts = df.groupby("url")["phishing"].nunique()
    conflicting_urls = set(label_counts[label_counts > 1].index)
    n_conflicting_urls = len(conflicting_urls)
    if n_conflicting_urls > 0:
        df = df[~df["url"].isin(conflicting_urls)].copy()
    after_conflicts = len(df)

    # Remove exact URL duplicates
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)
    after_dedup = len(df)

    df["source"] = source_name
    df["registered_domain"] = df["url"].map(extract_registered_domain)

    stats = {
        "source": source_name,
        "raw_rows": int(raw_rows),
        "after_valid_filter": int(after_valid),
        "conflicting_urls_removed": int(n_conflicting_urls),
        "after_conflict_removal": int(after_conflicts),
        "exact_duplicates_removed": int(after_conflicts - after_dedup),
        "final_rows": int(after_dedup),
        "unique_registered_domains": int(df["registered_domain"].nunique()),
        "class_distribution": {str(k): int(v) for k, v in df["phishing"].value_counts().items()},
    }
    return df, stats


def split_by_domain(df: pd.DataFrame, random_state: int = 42) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split dataframe into ~70% train, ~15% val, ~15% test with zero domain overlap."""
    gss1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=random_state)
    train_idx, temp_idx = next(gss1.split(df, df["phishing"], groups=df["registered_domain"]))
    train_df = df.iloc[train_idx].reset_index(drop=True)
    temp_df = df.iloc[temp_idx].reset_index(drop=True)

    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=random_state)
    val_idx, test_idx = next(gss2.split(temp_df, temp_df["phishing"], groups=temp_df["registered_domain"]))
    val_df = temp_df.iloc[val_idx].reset_index(drop=True)
    test_df = temp_df.iloc[test_idx].reset_index(drop=True)

    # Verify zero domain leakage
    train_doms = set(train_df["registered_domain"])
    val_doms = set(val_df["registered_domain"])
    test_doms = set(test_df["registered_domain"])
    assert len(train_doms & val_doms) == 0, "Domain leakage between train and val!"
    assert len(train_doms & test_doms) == 0, "Domain leakage between train and test!"
    assert len(val_doms & test_doms) == 0, "Domain leakage between val and test!"

    return train_df, val_df, test_df


def main() -> None:
    PROC_URLS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    all_stats = {}

    # 1. Primary dataset: PhishFusion
    pf_raw = pd.read_csv(RAW_URLS_DIR / "PhishFusion.csv")
    pf_clean, pf_stats = clean_url_df(pf_raw, "PhishFusion")
    train_df, val_df, test_df = split_by_domain(pf_clean, random_state=42)

    train_df.to_parquet(PROC_URLS_DIR / "train.parquet", index=False)
    val_df.to_parquet(PROC_URLS_DIR / "val.parquet", index=False)
    test_df.to_parquet(PROC_URLS_DIR / "test.parquet", index=False)

    pf_stats["splits"] = {
        "train": {"rows": len(train_df), "domains": int(train_df["registered_domain"].nunique()), "dist": {str(k): int(v) for k, v in train_df["phishing"].value_counts().items()}},
        "val": {"rows": len(val_df), "domains": int(val_df["registered_domain"].nunique()), "dist": {str(k): int(v) for k, v in val_df["phishing"].value_counts().items()}},
        "test": {"rows": len(test_df), "domains": int(test_df["registered_domain"].nunique()), "dist": {str(k): int(v) for k, v in test_df["phishing"].value_counts().items()}},
    }
    all_stats["PhishFusion"] = pf_stats
    print(f"PhishFusion cleaned={len(pf_clean):,} -> train={len(train_df):,}, val={len(val_df):,}, test={len(test_df):,}")

    # 2. External datasets
    pf_urls = set(pf_clean["url"])
    pf_domains = set(pf_clean["registered_domain"])

    for ext_name in ["ebbu2017", "phishstorm", "PhishTank"]:
        raw_df = pd.read_csv(RAW_URLS_DIR / f"{ext_name}.csv")
        clean_df, ext_stats = clean_url_df(raw_df, ext_name)
        clean_df["overlap_with_phishfusion_url"] = clean_df["url"].isin(pf_urls)
        clean_df["overlap_with_phishfusion_domain"] = clean_df["registered_domain"].isin(pf_domains)
        ext_stats["overlap_urls_with_phishfusion"] = int(clean_df["overlap_with_phishfusion_url"].sum())
        ext_stats["overlap_domains_rows_with_phishfusion"] = int(clean_df["overlap_with_phishfusion_domain"].sum())

        clean_df.to_parquet(PROC_URLS_DIR / f"external_{ext_name.lower()}.parquet", index=False)
        all_stats[ext_name] = ext_stats
        print(
            f"{ext_name}: cleaned={len(clean_df):,}, "
            f"url_overlap_pf={ext_stats['overlap_urls_with_phishfusion']:,}, "
            f"domain_overlap_rows_pf={ext_stats['overlap_domains_rows_with_phishfusion']:,}"
        )

    stats_path = REPORTS_DIR / "url_preprocessing_stats.json"
    with open(stats_path, "w", encoding="utf-8") as f:
        json.dump(all_stats, f, indent=2)
    print(f"Saved URL preprocessing stats to {stats_path}")


if __name__ == "__main__":
    main()

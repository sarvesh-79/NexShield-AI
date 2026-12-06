"""Inspect all downloaded raw URL and email datasets for NexShield AI.

Reports filename, rows, columns, column names, missing values, duplicate records,
class distribution, label meanings, file size, and dataset source.
Saves a structured JSON summary to data/reports/raw_inspection.json.
"""

import json
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RAW_URLS_DIR = ROOT / "data" / "raw" / "urls"
RAW_EMAILS_DIR = ROOT / "data" / "raw" / "emails"
REPORTS_DIR = ROOT / "data" / "reports"


def inspect_dataframe(df: pd.DataFrame, path: Path, source: str, label_col: str, label_meanings: dict) -> dict:
    """Compute inspection statistics for a single dataset."""
    missing = {col: int(df[col].isna().sum()) for col in df.columns}
    dup_rows = int(df.duplicated().sum())
    class_dist = {str(k): int(v) for k, v in df[label_col].value_counts(dropna=False).items()}

    info = {
        "filename": path.name,
        "path": str(path.relative_to(ROOT)).replace("\\", "/"),
        "file_size_bytes": path.stat().st_size,
        "file_size_mb": round(path.stat().st_size / (1024 * 1024), 2),
        "rows": int(len(df)),
        "columns": int(len(df.columns)),
        "column_names": list(df.columns),
        "missing_values": missing,
        "duplicate_rows": dup_rows,
        "class_distribution": class_dist,
        "label_meanings": label_meanings,
        "source": source,
    }
    return info


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    results = {"urls": [], "emails": []}

    url_sources = {
        "PhishFusion.csv": "aI-area/PhishDetecting (PhishFusion)",
        "ebbu2017.csv": "aI-area/PhishDetecting (Ebbu2017)",
        "phishstorm.csv": "aI-area/PhishDetecting (PhishStorm)",
        "PhishTank.csv": "aI-area/PhishDetecting (PhishTank/Common Crawl)",
        "merged.csv": "aI-area/PhishDetecting (Descriptive union - NOT for evaluation)",
    }

    print("=== URL DATASETS ===")
    for fname, source in url_sources.items():
        path = RAW_URLS_DIR / fname
        if not path.exists():
            print(f"[MISS] {fname}")
            continue
        df = pd.read_csv(path)
        label_col = "phishing" if "phishing" in df.columns else df.columns[-1]
        info = inspect_dataframe(
            df,
            path,
            source,
            label_col=label_col,
            label_meanings={"0": "Benign / Legitimate", "1": "Phishing"},
        )
        # Also check exact URL duplicates and conflicting labels for same URL
        if "url" in df.columns:
            info["duplicate_urls"] = int(df["url"].duplicated().sum())
            url_label_nunique = df.groupby("url")[label_col].nunique()
            info["conflicting_url_labels"] = int((url_label_nunique > 1).sum())
        results["urls"].append(info)
        print(
            f"{fname}: rows={info['rows']:,}, cols={info['columns']} {info['column_names']}, "
            f"missing={info['missing_values']}, dup_rows={info['duplicate_rows']:,}, "
            f"dist={info['class_distribution']}, size={info['file_size_mb']} MB"
        )

    print("\n=== EMAIL DATASETS ===")
    manar_path = RAW_EMAILS_DIR / "manar_merged_dataset.csv"
    if manar_path.exists():
        df_m = pd.read_csv(manar_path)
        info_m = inspect_dataframe(
            df_m,
            manar_path,
            "Manar-ibr/Phishing-Email-Detection-Dataset (Zenodo 17314806, Merged_Dataset.csv)",
            label_col="label",
            label_meanings={"0": "Safe / Legitimate", "1": "Phishing (includes spam/scam)"},
        )
        results["emails"].append(info_m)
        print(
            f"{manar_path.name}: rows={info_m['rows']:,}, cols={info_m['columns']} {info_m['column_names']}, "
            f"missing={info_m['missing_values']}, dup_rows={info_m['duplicate_rows']:,}, "
            f"dist={info_m['class_distribution']}, size={info_m['file_size_mb']} MB"
        )
    else:
        print(f"[MISS] {manar_path.name}")

    meajor_path = RAW_EMAILS_DIR / "meajor_cleaned_preprocessed.parquet.gzip"
    if meajor_path.exists():
        df_mj = pd.read_parquet(meajor_path)
        info_mj = inspect_dataframe(
            df_mj,
            meajor_path,
            "maevehogan/phishing-detector (Zenodo 18471483, MeAJOR Corpus, CC-BY-4.0)",
            label_col="label",
            label_meanings={"0": "Benign / Legitimate", "1": "Phishing (includes spam)"},
        )
        if "source" in df_mj.columns:
            info_mj["source_column_distribution"] = {
                str(k): int(v) for k, v in df_mj["source"].value_counts(dropna=False).items()
            }
        results["emails"].append(info_mj)
        print(
            f"{meajor_path.name}: rows={info_mj['rows']:,}, cols={info_mj['columns']} {info_mj['column_names']}, "
            f"missing={info_mj['missing_values']}, dup_rows={info_mj['duplicate_rows']:,}, "
            f"dist={info_mj['class_distribution']}, size={info_mj['file_size_mb']} MB"
        )
        if "source_column_distribution" in info_mj:
            print(f"  MeAJOR source distribution: {info_mj['source_column_distribution']}")
    else:
        print(f"[MISS] {meajor_path.name}")

    out_path = REPORTS_DIR / "raw_inspection.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\nSaved inspection report to {out_path}")


if __name__ == "__main__":
    main()

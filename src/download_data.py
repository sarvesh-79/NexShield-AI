"""Download raw URL and email phishing datasets for NexShield AI.

Downloads:
1. URL datasets from aI-area/PhishDetecting (GitHub raw) into data/raw/urls/
2. Email dataset (Merged_Dataset.csv) from Zenodo 17314806 into data/raw/emails/
3. MeAJOR Corpus (meajor_cleaned_preprocessed.parquet.gzip) from Zenodo 18471483 into data/raw/emails/

Never loads or unpickles any model/joblib/pickle files from external repositories.
"""

from pathlib import Path
import requests

ROOT = Path(__file__).resolve().parent.parent
RAW_URLS_DIR = ROOT / "data" / "raw" / "urls"
RAW_EMAILS_DIR = ROOT / "data" / "raw" / "emails"

URL_FILES = {
    "PhishFusion.csv": "https://raw.githubusercontent.com/aI-area/PhishDetecting/main/dataset/PhishFusion.csv",
    "ebbu2017.csv": "https://raw.githubusercontent.com/aI-area/PhishDetecting/main/dataset/ebbu2017.csv",
    "phishstorm.csv": "https://raw.githubusercontent.com/aI-area/PhishDetecting/main/dataset/phishstorm.csv",
    "PhishTank.csv": "https://raw.githubusercontent.com/aI-area/PhishDetecting/main/dataset/PhishTank.csv",
    "merged.csv": "https://raw.githubusercontent.com/aI-area/PhishDetecting/main/dataset/merged.csv",
}

EMAIL_FILES = {
    "manar_merged_dataset.csv": "https://zenodo.org/api/records/17314806/files/Merged_Dataset.csv/content",
    "meajor_cleaned_preprocessed.parquet.gzip": "https://zenodo.org/api/records/18471483/files/meajor_cleaned_preprocessed.parquet.gzip/content",
}


def download_file(url: str, dest: Path, chunk_size: int = 1024 * 1024) -> None:
    """Stream-download a file to dest if not already present."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 0:
        print(f"[SKIP] {dest.name} already exists ({dest.stat().st_size:,} bytes)", flush=True)
        return

    print(f"[GET ] {dest.name} <- {url}", flush=True)
    headers = {"User-Agent": "NexShield-AI-DatasetDownloader/1.0"}
    with requests.get(url, stream=True, timeout=(20, 60), headers=headers, allow_redirects=True) as resp:
        resp.raise_for_status()
        total = int(resp.headers.get("Content-Length", 0))
        downloaded = 0
        next_report = 25 * 1024 * 1024
        tmp_dest = dest.with_suffix(dest.suffix + ".part")
        with open(tmp_dest, "wb") as f:
            for chunk in resp.iter_content(chunk_size=chunk_size):
                if chunk:
                    f.write(chunk)
                    downloaded += len(chunk)
                    if downloaded >= next_report:
                        pct = (downloaded / total * 100) if total else 0
                        print(f"       {dest.name}: {downloaded / (1024*1024):.1f} MB ({pct:.1f}%)", flush=True)
                        next_report += 25 * 1024 * 1024
        tmp_dest.replace(dest)
    size_mb = dest.stat().st_size / (1024 * 1024)
    print(f"[DONE] {dest.name} ({size_mb:.2f} MB, expected={total:,} bytes)", flush=True)


def main() -> None:
    RAW_URLS_DIR.mkdir(parents=True, exist_ok=True)
    RAW_EMAILS_DIR.mkdir(parents=True, exist_ok=True)

    for fname, url in URL_FILES.items():
        download_file(url, RAW_URLS_DIR / fname)

    for fname, url in EMAIL_FILES.items():
        download_file(url, RAW_EMAILS_DIR / fname)

    print("All dataset downloads complete.")


if __name__ == "__main__":
    main()

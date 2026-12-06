# NexShield AI

**Your intelligent shield against digital threats**

[![Streamlit App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](YOUR_STREAMLIT_APP_URL)
![Python](https://img.shields.io/badge/python-3.x-blue)
![Built with](https://img.shields.io/badge/built%20with-Streamlit%20%7C%20scikit--learn%20%7C%20SQLite-6366F1)

**Live app:** `YOUR_STREAMLIT_APP_URL` *(replace this placeholder after deployment)*

NexShield AI is a phishing threat intelligence web app. You paste a URL, an email, or a short message, and trained machine-learning models return a prediction, a risk level, a model score, and a plain-English explanation of why it was flagged. It is built with Streamlit, scikit-learn and SQLite, and it reuses the trained pipelines from Phase 1 of the project.

> **Important:** NexShield AI gives guidance, not guarantees. Always verify suspicious links and emails through official channels. See [Known Limitations](#known-limitations).

---

## Table of Contents

1. [Features](#features)
2. [How It Works](#how-it-works)
3. [Screenshots](#screenshots)
4. [Project Structure](#project-structure)
5. [Models and Data](#models-and-data)
6. [Running Locally (Windows PowerShell)](#running-locally-windows-powershell)
7. [Running the Tests](#running-the-tests)
8. [Deploy on Streamlit Community Cloud](#deploy-on-streamlit-community-cloud)
9. [Using the App](#using-the-app)
10. [Security and Privacy](#security-and-privacy)
11. [Design System](#design-system)
12. [Known Limitations](#known-limitations)
13. [Dataset Attribution and Licences](#dataset-attribution-and-licences)
14. [Roadmap](#roadmap)
15. [Disclaimer](#disclaimer)

---

## Features

- **URL Scanner:** classifies a URL as Phishing or Legitimate from its text patterns (length, domain structure, subdomains, suspicious characters).
- **Email Scanner:** analyses email text for suspicious language such as urgency, account-verification requests, and link indicators.
- **Message Scanner:** applies the email model to short SMS or chat text. It is labelled "email model applied to messages" everywhere in the app.
- **Result card:** prediction badge, risk level (colour + icon + text label), model score gauge, explanation, and a "why flagged" list.
- **Dashboard:** KPI cards, a "Scan activity" chart with 1H / 24H / 7D / 30D ranges, a prioritised insights panel, and a latest-scans preview. All numbers come from real scan data.
- **Rule-based insights:** ranked Critical / High / Medium / Info cards generated from simple rules on your scan history. Each card has real actions: Open scan, Export PDF, Re-scan, Mark as reviewed, Delete.
- **Scan Results:** searchable and filterable history (type, risk, prediction, status, date range) with sorting, pagination, and an inspection dialog.
- **PDF reports:** download a report for any single scan.
- **Demo mode:** one-click sample inputs (fictional domains only) for URL, email and message, clearly tagged "Demo".
- **Rate limiting and input limits:** protects the app from abuse and oversized input.

## How It Works

```
Browser -> Streamlit app (app.py)
             |-> src/predict.py -> models/url_model.joblib
             |                  -> models/email_model.joblib
             |-> SQLite (storage/nexshield.db): per-session scan history
```

1. The models are loaded once at startup and cached, not on every interaction.
2. Each scan goes through `predict_url(url)` or `predict_email(text)` in `src/predict.py`.
3. The result (prediction, model score, risk category, explanation) is saved to SQLite for the current browser session.
4. The dashboard, results table, insights and PDF reports are all built from that stored data.

**Scanned URLs are never fetched, opened, resolved or previewed.** All user input is treated as untrusted text.

## Screenshots

*Add screenshots here after deployment (Dashboard, URL Scanner, Scan Results, inspection dialog).*

## Project Structure

| Path | Purpose |
|---|---|
| `app.py` | Streamlit entry point: `st.navigation`, sidebar, model health, session isolation |
| `app_pages/` | `dashboard.py`, `url_scanner.py`, `email_scanner.py`, `message_scanner.py`, `scan_results.py`, `about.py` |
| `app_core/` | `db.py`, `scanner.py`, `insights.py`, `report.py`, `theme.py`, `components.py`, `demo_samples.py`, `ratelimit.py` |
| `src/` | Phase 1 ML pipelines, feature extractors, and `predict.py` (`predict_url`, `predict_email`) |
| `models/` | Trained `url_model.joblib` (1.53 MB) and `email_model.joblib` (1.84 MB) |
| `data/reports/` | Dataset audit and model evaluation reports |
| `.streamlit/config.toml` | Dark obsidian and electric-indigo theme configuration |
| `tests/` | Core unit tests and Streamlit `AppTest` smoke tests |
| `requirements.txt` | Python dependencies (versions pinned to match the trained models) |

## Models and Data

NexShield AI uses two separate models, trained in Phase 1:

| Model | Input | Approach |
|---|---|---|
| URL phishing model | URL text | Character-level TF-IDF and URL features with Logistic Regression |
| Email phishing model | Email body text | Text cleaning, TF-IDF and email features with Logistic Regression |

- Splits were built to avoid leakage: duplicates removed before splitting, URLs grouped by registered domain, and near-identical emails removed.
- Full details are in `data/reports/`:
  - `dataset_audit.md`: dataset sources, row counts, label mappings, cleaning, duplicates removed
  - `url_model_report.md` and `email_model_report.md`: metrics, confusion matrices, errors, limitations
  - `training_summary.json`: machine-readable summary
- **The model score is an uncalibrated score between 0 and 1. It is not a guaranteed probability.**

## Running Locally (Windows PowerShell)

```powershell
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

Open in your browser: **http://localhost:8501**

## Running the Tests

```powershell
.\venv\Scripts\python.exe -m pytest tests
```

Or run the test files directly:

```powershell
.\venv\Scripts\python.exe tests/test_core.py
.\venv\Scripts\python.exe tests/test_app.py
```

## Deploy on Streamlit Community Cloud

1. Push the repository to GitHub.
2. Go to [share.streamlit.io](https://share.streamlit.io) and click **Create app**.
3. Fill in:
   - **Repository:** `sarvesh-79/Nexshield-AI`
   - **Branch:** `main`
   - **Main file path:** `app.py`
   - **Python version** (Advanced settings): the same version as your local `venv` (3.14.x), or the closest one offered
4. Click **Deploy**, then copy the app URL into the "Live app" line and the badge at the top of this README.

**Important (ephemeral storage):** Streamlit Community Cloud has no persistent filesystem. Scan history in `storage/nexshield.db` is scoped per browser session and may be reset when the app restarts or redeploys.

**Model compatibility:** the `.joblib` models are sensitive to the scikit-learn version. Keep the versions in `requirements.txt` pinned to the ones used for training.

## Using the App

1. Open a scanner page (URL, Email or Message) and paste your text, or click a demo sample.
2. Read the result card: prediction, risk level, model score and the "why flagged" findings.
3. Open **Scan Results** to search and filter your history. Select a row to open the inspection dialog.
4. From the dialog or the dashboard insights you can export a PDF, re-scan, mark as reviewed, or delete.
5. Turn on **Demo mode** in the sidebar to explore the app with labelled sample data.

## Security and Privacy

- Input limits: URLs up to 2048 characters, emails and messages up to 20,000 characters. Empty input is rejected.
- No network requests are ever made to scanned URLs. No link previews and no redirects.
- All user text is HTML-escaped before display. Scanned URLs are shown as plain text, never as clickable links.
- Basic per-session rate limiting on scans.
- Scan history is scoped to each browser session, so visitors never see each other's scans.
- Secrets, databases and virtual environments (`.env`, `*.db`, `storage/`, `venv/`) are kept out of Git.

## Design System

A dark "deep obsidian + electric indigo" interface:

- **Typography:** Space Grotesk (headings), Inter (body), JetBrains Mono (scan IDs, timestamps, URLs, scores)
- **Colours:** background about `#07070B`, indigo accent about `#6366F1`, hairline borders at low-opacity white
- **Risk levels:** Low (green), Medium (amber), High (orange), Critical (red). Colour is always paired with an icon and a text label.
- **Accessibility:** visible focus rings, AA contrast, reduced-motion support

## Known Limitations

- **Old email training data (1998-2008 era):** the email model was trained on older corpora (`Manar-ibr` and `MeAJOR`, including Enron, Ling, SpamAssassin, TREC 2005-2007, CEAS, Nazario_5 and Nigerian_5) that count general spam as phishing. It may miss modern phishing such as SaaS/OAuth lures, QR-code phishing, and AI-written spear phishing.
- **Message scanner:** it reuses the email model on short SMS/chat text, so accuracy on messages is not separately validated.
- **Guidance only:** scores are uncalibrated logistic-regression outputs in `[0, 1]`, not guaranteed probabilities.
- **URL text only:** URLs are judged from their text alone. Page content, redirects and reputation are never checked.
- **Per-session, non-permanent history:** history is isolated per browser session and is lost when the session ends or the Streamlit Cloud app restarts.
- **Streamlit UI limits:** the inspection panel is a dialog rather than a slide-in drawer, and the Scan activity chart is not live network monitoring.

## Dataset Attribution and Licences

The models were trained on these public sources. Full details, label mappings and exact licences are recorded in `data/reports/dataset_audit.md`.

- **PhishDetecting** (aI-area): URL datasets. https://github.com/aI-area/PhishDetecting
- **Phishing Email Detection Dataset** (Manar-ibr): email dataset. Zenodo DOI: https://doi.org/10.5281/zenodo.17314806
- **MeAJOR Corpus**: 108,685 labelled emails, released under **CC-BY-4.0**, which requires attribution. Zenodo DOI: https://doi.org/10.5281/zenodo.18471483

The MeAJOR repository documents a discrepancy between the source corpora described in the paper and those present in the released dataset. This limitation is recorded in the dataset audit.

## Roadmap

Not built yet:

- Browser extension
- Gmail integration
- Retraining the email model on modern phishing data
- Persistent database for scan history

## Disclaimer

NexShield AI is an educational project. Its predictions can be wrong, so do not rely on them as your only protection against phishing. Never click suspicious links to "test" them.

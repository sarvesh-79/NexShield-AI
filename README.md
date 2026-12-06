<<<<<<< HEAD
# Nexshield-AI
=======
# NexShield AI

> **Your intelligent shield against digital threats**

NexShield AI is a phishing threat intelligence web application built with **Streamlit**, **scikit-learn**, and **SQLite**, reusing trained ML pipelines for URLs, emails, and short messages.

---

## Project Structure

- `app.py` — Streamlit entry point (`st.navigation`, sidebar, model health, session isolation)
- `app_pages/` — `dashboard.py`, `url_scanner.py`, `email_scanner.py`, `message_scanner.py`, `scan_results.py`, `about.py`
- `app_core/` — `db.py`, `scanner.py`, `insights.py`, `report.py`, `theme.py`, `components.py`, `demo_samples.py`, `ratelimit.py`
- `src/` — Phase 1 ML pipelines, feature extractors, and `predict.py` (`predict_url`, `predict_email`)
- `models/` — Trained `url_model.joblib` (`1.53 MB`) and `email_model.joblib` (`1.84 MB`)
- `data/reports/` — Dataset audit and model evaluation reports
- `.streamlit/config.toml` — Dark obsidian + electric indigo theme configuration
- `tests/` — Core unit tests and Streamlit `AppTest` smoke tests

---

## Running Locally (Windows PowerShell)

```powershell
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

Open in your browser: `http://localhost:8501`

### Run Tests

```powershell
.\venv\Scripts\python.exe -m pytest tests
```

*(Or run directly with Python: `.\venv\Scripts\python.exe tests/test_core.py` and `.\venv\Scripts\python.exe tests/test_app.py`)*

---

## Deploy on Streamlit Community Cloud

- **Repository:** `sarvesh-79/NexShield-AI`
- **Branch:** `main`
- **Main file path:** `app.py`
- **Python version:** `3.14` (matches local `venv` Python `3.14.7`)

> **Important (Ephemeral Storage):** Streamlit Community Cloud provides an ephemeral filesystem with no persistent database. Scan history saved to `storage/nexshield.db` is scoped per browser session and may be reset when the app container restarts or redeploys.

---

## Known Limitations

- **Historical Email Training Data (1998–2008 era):** The email model was trained on older corpora (`Manar-ibr` / `MeAJOR` — Enron, Ling, SpamAssassin, TREC 2005–2007, CEAS, Nazario_5, Nigerian_5) that count general spam as phishing. It may miss modern phishing (e.g., SaaS/OAuth lures, QR phishing, or LLM-authored spear phishing).
- **Message Scanner:** Reuses the email model on short SMS/chat text (`email model applied to messages`).
- **Guidance Only:** Output values are uncalibrated logistic regression **model scores** in `[0, 1]`, not guaranteed probabilities.
- **URL-Only String Inspection:** Scanned URLs are treated strictly as untrusted text and are never fetched, resolved, or opened.
- **Per-Session History:** Scan history is scoped to each browser session ID so public visitors do not see other visitors' scans.
>>>>>>> e10e9c6 (Add NexShield AI phase 1 models and Streamlit app)

"""About, Model Limitations, Dataset Attributions, and Deployment Notes."""

from __future__ import annotations

import streamlit as st

from app_core.components import render_page_header
from app_core.links import GITHUB_REPO_URL, README_URL
from app_core.scanner import health


def main() -> None:
    render_page_header(
        title="About & Limitations",
        subtitle="Model architecture, dataset attributions, privacy boundaries, and Streamlit Cloud notes.",
        show_timeframe=False,
    )

    status = health()
    c1, c2 = st.columns(2)
    with c1:
        st.metric("URL Model (`url_model.joblib`)", "Loaded" if status["url_model_loaded"] else "Error")
    with c2:
        st.metric("Email Model (`email_model.joblib`)", "Loaded" if status["email_model_loaded"] else "Error")

    st.markdown(
        """
        <div class="ns-card">
            <h3 style="margin-top:0;">Important Model Limitations</h3>
            <ul>
                <li><strong>Historical Email Corpora (1998–2008 era):</strong> The email model was trained on older corpora (Enron, Ling, SpamAssassin, TREC 2005–2007, CEAS, Nazario_5, Nigerian_5) that <strong>count general spam and scam emails as phishing</strong>. It may miss modern phishing techniques (e.g., SaaS/OAuth credential harvesting, QR-code lures, or AI-generated spear phishing).</li>
                <li><strong>Message Scanner Reuse:</strong> The Message Scanner reuses the email model on short SMS/chat text (<em>email model applied to messages</em>).</li>
                <li><strong>Guidance Only:</strong> Returned values are uncalibrated logistic regression <strong>model scores</strong> in <code>[0, 1]</code>, not guaranteed probabilities. Results are guidance, not a security guarantee.</li>
                <li><strong>URL-Only String Inspection:</strong> Scanned URLs are treated strictly as untrusted text and are <strong>never fetched, resolved, or opened</strong>. Compromised legitimate domains or URL shorteners without lexical cues may not be flagged.</li>
            </ul>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="ns-card">
            <h3 style="margin-top:0;">Streamlit Community Cloud & Storage</h3>
            <ul>
                <li><strong>Ephemeral Filesystem:</strong> Streamlit Community Cloud provides an ephemeral filesystem with no persistent database. Scan history stored in <code>storage/nexshield.db</code> may be reset when the app container restarts or redeploys.</li>
                <li><strong>Per-Session Isolation:</strong> Scan history is scoped to your browser session ID so public visitors do not see each other's submitted URLs, emails, or messages.</li>
                <li><strong>No Live Network Monitoring:</strong> The dashboard auto-refreshes your session scan history from SQLite; it does not monitor live network traffic or external inboxes.</li>
            </ul>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.subheader("Documentation and source code")
    st.markdown(
        f"""
        <div class="ns-card" style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;">
            <a class="ns-pill-link" href="{README_URL}" target="_blank" rel="noopener noreferrer"
               aria-label="Open NexShield AI README documentation on GitHub in a new tab">
                📖 Documentation (README) ↗
            </a>
            <a class="ns-pill-link" href="{GITHUB_REPO_URL}" target="_blank" rel="noopener noreferrer"
               aria-label="Open NexShield AI GitHub repository in a new tab">
                💻 GitHub Repository ↗
            </a>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.subheader("Dataset Attributions & Licences")
    st.markdown(
        """
        - **PhishDetecting (URLs):** `aI-area/PhishDetecting` (LitePhish), GitHub (`https://github.com/aI-area/PhishDetecting`). Third-party source attributions (PhishFusion, Ebbu2017, PhishStorm, PhishTank/Common Crawl) remain applicable.
        - **Phishing-Email-Detection-Dataset:** Alhuzali, A., Alloqmani, A., Aljabri, M., & Alharbi, F. (2025). *Phishing-Email-Detection-Dataset* [Data set]. Zenodo (`https://doi.org/10.5281/zenodo.17314806`). Licence: **CC-BY-4.0**.
        - **MeAJOR Corpus:** Mendes, P. et al. (2025). *MeAJOR Corpus: A Multi-Source Dataset for Phishing Email Detection* [Data set]. Zenodo (`https://doi.org/10.5281/zenodo.18471483`). Licence: **CC-BY-4.0** (attribution required).
        """
    )


main()

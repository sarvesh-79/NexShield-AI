"""NexShield AI — Streamlit Community Cloud Entry Point."""

from __future__ import annotations

import sys
import uuid
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import streamlit as st

from app_core.components import render_sidebar_brand
from app_core.db import init_db
from app_core.links import README_URL
from app_core.scanner import health
from app_core.theme import inject_theme

st.set_page_config(
    page_title="NexShield AI — Phishing Threat Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_theme()
init_db()

# Per-browser-session isolation so public visitors do not see each other's scans
if "session_id" not in st.session_state:
    st.session_state["session_id"] = str(uuid.uuid4())
if "scan_timestamps" not in st.session_state:
    st.session_state["scan_timestamps"] = []
if "demo_mode" not in st.session_state:
    st.session_state["demo_mode"] = False
if "global_timeframe" not in st.session_state:
    st.session_state["global_timeframe"] = "7D"

model_health = health()

render_sidebar_brand()

pages = [
    st.Page("app_pages/dashboard.py", title="Dashboard", icon="📊", default=True),
    st.Page("app_pages/url_scanner.py", title="URL Scanner", icon="🔗"),
    st.Page("app_pages/email_scanner.py", title="Email Scanner", icon="📧"),
    st.Page("app_pages/message_scanner.py", title="Message Scanner", icon="💬"),
    st.Page("app_pages/scan_results.py", title="Scan Results", icon="🗂️"),
    st.Page("app_pages/about.py", title="About & Limitations", icon="ℹ️"),
]

nav = st.navigation(pages)

with st.sidebar:
    st.divider()
    st.toggle(
        "Demo mode",
        key="demo_mode",
        help="Show one-click fictional (.example / .test / .invalid) sample inputs on scanner pages.",
    )
    st.markdown(
        f'<a class="ns-pill-link" style="width:100%;margin-top:8px;" '
        f'href="{README_URL}" target="_blank" rel="noopener noreferrer" '
        f'aria-label="Open Documentation (README) on GitHub in a new tab">'
        f'📖 Documentation (README) ↗</a>',
        unsafe_allow_html=True,
    )
    if not model_health["healthy"]:
        st.error(
            f"Model warning: {model_health['error'] or 'One or more models could not be loaded.'}"
        )
    else:
        st.caption("Models ready · Session-scoped history")

nav.run()

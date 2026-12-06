"""Dark obsidian + electric indigo design system for NexShield AI."""

from __future__ import annotations

import streamlit as st

THEME_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Space+Grotesk:wght@500;600;700&display=swap');

:root {
    --bg-0: #07070B;
    --bg-1: #0D0D14;
    --bg-2: #13131C;
    --bg-3: #1A1A26;
    --accent: #6366F1;
    --accent-soft: #5B5BFF;
    --border-hairline: rgba(255, 255, 255, 0.08);
    --border-strong: rgba(255, 255, 255, 0.14);
    --text-primary: #F3F4F8;
    --text-secondary: #A5A6C0;
    --risk-low: #22C55E;
    --risk-medium: #F59E0B;
    --risk-high: #F97316;
    --risk-critical: #EF4444;
    --radius-card: 16px;
    --radius-pill: 9999px;
}

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    color: var(--text-primary);
}

h1, h2, h3, h4, .ns-heading {
    font-family: 'Space Grotesk', 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    letter-spacing: -0.02em;
}

.ns-mono, code, pre {
    font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace !important;
}

.stApp {
    background-color: var(--bg-0);
}

section[data-testid="stSidebar"] {
    background-color: var(--bg-1);
    border-right: 1px solid var(--border-hairline);
}

/* Pill-shaped navigation links & buttons */
section[data-testid="stSidebar"] a[data-testid="stSidebarNavLink"] {
    border-radius: var(--radius-pill);
    padding: 8px 14px;
    margin: 2px 0;
    transition: background-color 180ms ease, border-color 180ms ease;
}

section[data-testid="stSidebar"] a[data-testid="stSidebarNavLink"][aria-current="page"] {
    background: linear-gradient(90deg, rgba(91, 91, 255, 0.22), rgba(99, 102, 241, 0.10));
    border: 1px solid rgba(99, 102, 241, 0.45);
    box-shadow: 0 0 18px rgba(99, 102, 241, 0.18);
}

.stButton > button, .stDownloadButton > button {
    border-radius: var(--radius-pill) !important;
    transition: transform 160ms ease, box-shadow 180ms ease, background-color 180ms ease, border-color 180ms ease !important;
}

.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, var(--accent-soft), var(--accent)) !important;
    border: 1px solid rgba(255, 255, 255, 0.14) !important;
    color: #FFFFFF !important;
    box-shadow: 0 0 20px rgba(99, 102, 241, 0.25);
}

.stButton > button[kind="primary"]:hover {
    box-shadow: 0 0 26px rgba(99, 102, 241, 0.40);
    transform: translateY(-1px);
}

/* Visible focus rings for WCAG AA keyboard accessibility */
button:focus-visible, a:focus-visible, input:focus-visible, textarea:focus-visible, select:focus-visible {
    outline: 2px solid var(--accent) !important;
    outline-offset: 2px !important;
}

/* Rounded 16px cards with tonal layering */
.ns-card {
    background-color: var(--bg-2);
    border: 1px solid var(--border-hairline);
    border-radius: var(--radius-card);
    padding: 16px 20px;
    margin-bottom: 12px;
    animation: nsFadeSlide 200ms ease-out;
}

.ns-card-elevated {
    background-color: var(--bg-3);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-card);
    padding: 16px 20px;
    margin-bottom: 12px;
    animation: nsFadeSlide 220ms ease-out;
}

.ns-kpi-card {
    background: linear-gradient(180deg, var(--bg-2) 0%, var(--bg-1) 100%);
    border: 1px solid var(--border-hairline);
    border-radius: var(--radius-card);
    padding: 16px 20px;
    animation: nsFadeSlide 220ms ease-out;
}

.ns-kpi-label {
    font-size: 0.78rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-secondary);
    margin-bottom: 6px;
}

.ns-kpi-value {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 1.85rem;
    font-weight: 700;
    color: var(--text-primary);
    line-height: 1.15;
    animation: nsCountReveal 240ms ease-out;
}

.ns-kpi-delta {
    font-size: 0.8rem;
    color: var(--text-secondary);
    margin-top: 6px;
}

.ns-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 12px;
    border-radius: var(--radius-pill);
    font-size: 0.78rem;
    font-weight: 600;
    line-height: 1.3;
    border: 1px solid var(--border-hairline);
}

a.ns-pill-link {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 8px 16px;
    border-radius: var(--radius-pill);
    font-size: 0.85rem;
    font-weight: 600;
    color: var(--text-primary) !important;
    background-color: var(--bg-2);
    border: 1px solid var(--border-strong);
    text-decoration: none !important;
    transition: background-color 180ms ease, border-color 180ms ease, box-shadow 180ms ease;
}

a.ns-pill-link:hover {
    background-color: var(--bg-3);
    border-color: var(--accent);
    box-shadow: 0 0 16px rgba(99, 102, 241, 0.25);
}

a.ns-pill-link:focus-visible {
    outline: 2px solid var(--accent) !important;
    outline-offset: 2px !important;
}

.ns-muted {
    color: var(--text-secondary);
    font-size: 0.88rem;
}

.ns-score-track {
    width: 100%;
    height: 10px;
    background-color: var(--bg-1);
    border-radius: var(--radius-pill);
    border: 1px solid var(--border-hairline);
    overflow: hidden;
    margin: 8px 0;
}

.ns-score-fill {
    height: 100%;
    border-radius: var(--radius-pill);
    transition: width 240ms ease;
}

@keyframes nsFadeSlide {
    from { opacity: 0; transform: translateY(4px); }
    to { opacity: 1; transform: translateY(0); }
}

@keyframes nsCountReveal {
    from { opacity: 0.4; transform: translateY(3px); }
    to { opacity: 1; transform: translateY(0); }
}

@media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
        animation-duration: 0.001ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.001ms !important;
    }
}
</style>
"""


def inject_theme() -> None:
    """Inject custom dark obsidian + electric indigo CSS into the Streamlit page."""
    st.markdown(THEME_CSS, unsafe_allow_html=True)

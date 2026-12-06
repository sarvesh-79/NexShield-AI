"""Reusable UI components for NexShield AI."""

from __future__ import annotations

import html
from typing import Any

import streamlit as st

from app_core.db import delete_scan, get_scan, set_status
from app_core.report import build_pdf
from app_core.scanner import run_scan

SHIELD_SVG = """
<svg width="28" height="28" viewBox="0 0 24 24" fill="none"
     xmlns="http://www.w3.org/2000/svg" aria-label="NexShield AI Logo" role="img">
  <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z"
        fill="url(#nsGrad)" stroke="#818CF8" stroke-width="1.4"/>
  <path d="M9.2 12.2L11.2 14.2L15.2 9.8" stroke="#F8FAFC" stroke-width="2"
        stroke-linecap="round" stroke-linejoin="round"/>
  <defs>
    <linearGradient id="nsGrad" x1="4" y1="2" x2="20" y2="23" gradientUnits="userSpaceOnUse">
      <stop stop-color="#5B5BFF"/>
      <stop offset="1" stop-color="#312E81"/>
    </linearGradient>
  </defs>
</svg>
"""

RISK_META = {
    "Low": {"icon": "🟢", "color": "#22C55E", "bg": "rgba(34, 197, 94, 0.14)"},
    "Medium": {"icon": "🟡", "color": "#F59E0B", "bg": "rgba(245, 158, 11, 0.14)"},
    "High": {"icon": "🟠", "color": "#F97316", "bg": "rgba(249, 115, 22, 0.14)"},
    "Critical": {"icon": "🔴", "color": "#EF4444", "bg": "rgba(239, 68, 68, 0.16)"},
}


def render_sidebar_brand() -> None:
    """Render shield SVG logo, wordmark, and tagline in the persistent sidebar."""
    st.sidebar.markdown(
        f"""
        <div style="display:flex;align-items:center;gap:10px;padding:4px 0 8px 0;">
            {SHIELD_SVG}
            <div>
                <div class="ns-heading" style="font-size:1.15rem;font-weight:700;line-height:1.1;">
                    NexShield AI
                </div>
                <div class="ns-muted" style="font-size:0.74rem;margin-top:2px;">
                    Your intelligent shield against digital threats
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def risk_badge_html(risk: str) -> str:
    """Return accessible HTML pill with color + icon + text label."""
    safe_risk = html.escape(str(risk))
    meta = RISK_META.get(risk, RISK_META["Low"])
    return (
        f'<span class="ns-pill" style="color:{meta["color"]};'
        f'background:{meta["bg"]};border-color:{meta["color"]}44;">'
        f'{meta["icon"]} {safe_risk} Risk</span>'
    )


def prediction_badge_html(prediction: str, is_demo: bool = False) -> str:
    """Return accessible HTML pill for Phishing vs Legitimate (+ optional Demo tag)."""
    safe_pred = html.escape(str(prediction))
    if prediction == "Phishing":
        color = "#EF4444"
        bg = "rgba(239, 68, 68, 0.16)"
        icon = "⚠️"
    else:
        color = "#22C55E"
        bg = "rgba(34, 197, 94, 0.14)"
        icon = "✅"

    demo_html = ""
    if is_demo:
        demo_html = (
            ' <span class="ns-pill" style="color:#A5B4FC;'
            'background:rgba(99,102,241,0.16);border-color:rgba(99,102,241,0.4);">'
            "Demo</span>"
        )
    return (
        f'<span class="ns-pill" style="color:{color};background:{bg};'
        f'border-color:{color}44;">{icon} {safe_pred}</span>{demo_html}'
    )


def render_page_header(
    title: str,
    subtitle: str,
    show_timeframe: bool = False,
    timeframe_key: str = "global_timeframe",
    primary_label: str | None = None,
    primary_page: str | None = None,
) -> str:
    """Render top-of-page title, optional timeframe pills, and optional primary action."""
    col_title, col_right = st.columns([3, 2])
    with col_title:
        st.markdown(f"<h1 style='margin-bottom:2px;'>{html.escape(title)}</h1>", unsafe_allow_html=True)
        st.markdown(f"<p class='ns-muted' style='margin-top:0;'>{html.escape(subtitle)}</p>", unsafe_allow_html=True)

    selected_tf = st.session_state.get(timeframe_key, "7D")
    with col_right:
        if show_timeframe:
            tf = st.pills(
                "Timeframe",
                options=["1H", "24H", "7D", "30D"],
                default=selected_tf,
                key=f"{timeframe_key}_pills",
                label_visibility="collapsed",
            )
            if tf:
                selected_tf = tf
                st.session_state[timeframe_key] = tf
        if primary_label and primary_page:
            if st.button(
                primary_label,
                type="primary",
                key=f"hdr_primary_{timeframe_key}",
                use_container_width=True,
            ):
                st.switch_page(primary_page)

    return selected_tf


def render_result_card(scan: dict[str, Any]) -> None:
    """Render unified scanner result card with escaped text and model score gauge."""
    risk = scan["risk_category"]
    meta = RISK_META.get(risk, RISK_META["Low"])
    score_pct = max(0, min(100, int(round(float(scan["model_score"]) * 100))))
    safe_short_id = html.escape(scan["short_id"])
    safe_ts = html.escape(scan["timestamp"])
    safe_type = html.escape(scan["type"].upper())
    type_note = " (email model applied to messages)" if scan["type"] == "message" else ""

    st.markdown(
        f"""
        <div class="ns-card-elevated">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    {prediction_badge_html(scan["prediction"], scan.get("is_demo", False))}
                    {risk_badge_html(risk)}
                    <span class="ns-pill ns-mono" style="color:#C7D2FE;background:rgba(99,102,241,0.10);">
                        {safe_short_id}
                    </span>
                </div>
                <span class="ns-muted ns-mono" style="font-size:0.78rem;">
                    {safe_type}{html.escape(type_note)} · {safe_ts}
                </span>
            </div>
            <div style="margin-top:14px;">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                    <span class="ns-muted" style="font-size:0.82rem;font-weight:600;">
                        Model Score (0.00 – 1.00)
                    </span>
                    <span class="ns-mono" style="font-weight:700;color:{meta['color']};">
                        {scan['model_score']:.4f}
                    </span>
                </div>
                <div class="ns-score-track" role="progressbar" aria-valuenow="{score_pct}" aria-valuemin="0" aria-valuemax="100">
                    <div class="ns-score-fill" style="width:{score_pct}%;background:{meta['color']};"></div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.caption(
        f"Score note: {scan['score_note']}",
        help=scan["score_note"],
    )

    st.markdown("**Why Flagged / Model Explanation**")
    reasons = [r.strip() for r in str(scan["explanation"]).split(";") if r.strip()]
    if reasons:
        for reason in reasons:
            st.markdown(f"- {html.escape(reason)}")
    else:
        st.markdown("- No additional indicators returned.")

    st.markdown("**Scanned Input (Untrusted Plain Text — Never Fetched or Linked)**")
    st.code(scan["input_text"], language=None)


@st.dialog("Scan Inspection", width="large")
def open_scan_dialog(scan_id: int, session_id: str) -> None:
    """Modal inspection dialog for a selected scan record."""
    scan = get_scan(scan_id, session_id=session_id)
    if scan is None:
        st.warning("This scan record no longer exists.")
        return

    render_result_card(scan)

    st.divider()
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        pdf_bytes = build_pdf(scan["id"], session_id=session_id)
        st.download_button(
            "Export PDF",
            data=pdf_bytes,
            file_name=f"{scan['short_id']}.pdf",
            mime="application/pdf",
            key=f"dlg_pdf_{scan['id']}",
            use_container_width=True,
        )

    with col2:
        if st.button("Re-scan", use_container_width=True, key=f"dlg_rescan_{scan['id']}"):
            try:
                new_scan = run_scan(
                    session_id=session_id,
                    scan_type=scan["type"],
                    raw_input=scan["input_text"],
                    is_demo=scan.get("is_demo", False),
                    rate_timestamps=st.session_state.get("scan_timestamps"),
                )
                st.session_state["inspect_scan_id"] = new_scan["id"]
                st.success(f"Re-scanned as {new_scan['short_id']}")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))

    with col3:
        next_status = "reviewed" if scan["status"] == "new" else "new"
        btn_label = "Mark reviewed" if scan["status"] == "new" else "Reopen (new)"
        if st.button(btn_label, use_container_width=True, key=f"dlg_status_{scan['id']}"):
            set_status(scan["id"], next_status, session_id=session_id)
            st.rerun()

    with col4:
        confirm_key = f"confirm_delete_{scan['id']}"
        if not st.session_state.get(confirm_key, False):
            if st.button("Delete", use_container_width=True, key=f"dlg_del_{scan['id']}"):
                st.session_state[confirm_key] = True
                st.rerun()
        else:
            if st.button(
                "Confirm Delete",
                type="primary",
                use_container_width=True,
                key=f"dlg_del_confirm_{scan['id']}",
            ):
                delete_scan(scan["id"], session_id=session_id)
                st.session_state.pop(confirm_key, None)
                st.session_state.pop("inspect_scan_id", None)
                st.rerun()

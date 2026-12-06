"""Dashboard page for NexShield AI."""

from __future__ import annotations

import html

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from app_core.components import (
    open_scan_dialog,
    render_page_header,
    risk_badge_html,
)
from app_core.db import activity, delete_scan, list_scans, set_status, stats
from app_core.demo_samples import DEMO_SAMPLES
from app_core.insights import get_insights
from app_core.report import build_pdf
from app_core.scanner import health, run_scan


def _seed_demo_scans(session_id: str) -> None:
    """Run a small set of clearly tagged Demo scans using the real ML models."""
    samples = [
        ("url", DEMO_SAMPLES["url"][0]["value"]),
        ("url", DEMO_SAMPLES["url"][2]["value"]),
        ("email", DEMO_SAMPLES["email"][0]["value"]),
        ("message", DEMO_SAMPLES["message"][2]["value"]),
    ]
    for scan_type, text in samples:
        run_scan(
            session_id=session_id,
            scan_type=scan_type,
            raw_input=text,
            is_demo=True,
            rate_timestamps=st.session_state.get("scan_timestamps"),
        )


def _enable_demo_mode(session_id: str) -> None:
    """Callback to enable demo mode before sidebar widgets are instantiated."""
    st.session_state["demo_mode"] = True
    st.session_state.pop("dash_demo_error", None)
    try:
        _seed_demo_scans(session_id)
    except Exception as exc:
        st.session_state["dash_demo_error"] = f"Could not run demo scans: {exc}"


def _render_kpi_card(label: str, value: str, delta_text: str | None = None) -> None:
    delta_html = (
        f'<div class="ns-kpi-delta">{html.escape(delta_text)}</div>'
        if delta_text is not None
        else '<div class="ns-kpi-delta">Current session window</div>'
    )
    st.markdown(
        f"""
        <div class="ns-kpi-card">
            <div class="ns-kpi-label">{html.escape(label)}</div>
            <div class="ns-kpi-value">{html.escape(value)}</div>
            {delta_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


@st.fragment(run_every=10)
def _render_activity_section(session_id: str, timeframe: str) -> None:
    """Auto-refreshing scan activity chart (every 10s, session DB only)."""
    st.subheader("Scan Activity")
    st.caption(
        "Session scan history aggregated by time bucket — NOT live network monitoring."
    )
    act = activity(session_id=session_id, range=timeframe.lower())
    df = pd.DataFrame(act)

    if df.empty or df["total"].sum() == 0:
        st.info("No scan activity recorded in this timeframe yet.")
        return

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=df["bucket"],
            y=df["phishing"],
            name="Phishing",
            mode="lines+markers",
            line=dict(color="#EF4444", width=2, shape="spline"),
            marker=dict(size=5, color="#EF4444"),
        )
    )
    fig.add_trace(
        go.Scatter(
            x=df["bucket"],
            y=df["legitimate"],
            name="Legitimate",
            mode="lines+markers",
            line=dict(color="#22C55E", width=2, shape="spline"),
            marker=dict(size=5, color="#22C55E"),
        )
    )
    fig.update_layout(
        hovermode="x unified",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(13,13,20,0.6)",
        font=dict(color="#F3F4F8", family="Inter, sans-serif"),
        margin=dict(l=16, r=16, t=16, b=16),
        height=300,
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        xaxis=dict(showgrid=False, title=None, tickfont=dict(color="#A5A6C0")),
        yaxis=dict(
            showgrid=True,
            gridcolor="rgba(255,255,255,0.06)",
            title="Scans",
            tickfont=dict(color="#A5A6C0"),
        ),
    )
    st.plotly_chart(fig, use_container_width=True)


def main() -> None:
    session_id = st.session_state["session_id"]

    if not health()["healthy"]:
        st.error(
            "One or more ML models failed to load. Check the sidebar or About page for details."
        )

    tf = render_page_header(
        title="Threat Intelligence Dashboard",
        subtitle="Session-scoped phishing triage, scan activity, and rule-based insights.",
        show_timeframe=True,
        timeframe_key="global_timeframe",
        primary_label="New URL Scan",
        primary_page="app_pages/url_scanner.py",
    )

    summary = stats(session_id=session_id, range=tf.lower())

    if summary["total_scans"] == 0:
        st.markdown(
            """
            <div class="ns-card">
                <h3 style="margin-top:0;">No scans in this session yet</h3>
                <p class="ns-muted">
                    Run a URL, Email, or Message scan from the sidebar, or launch Demo Mode
                    to populate sample scans tagged as <strong>Demo</strong>.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.session_state.get("dash_demo_error"):
            st.error(st.session_state["dash_demo_error"])
        col_a, col_b = st.columns([1, 3])
        with col_a:
            st.button(
                "Try demo mode",
                type="primary",
                key="dash_try_demo_btn",
                on_click=_enable_demo_mode,
                args=(session_id,),
                use_container_width=True,
            )
        return

    # KPI Row
    k1, k2, k3, k4 = st.columns(4)
    chg = summary["change"] if summary["has_previous_data"] else None
    with k1:
        delta = f"{chg['total_delta']:+d} vs prev {tf}" if chg else None
        _render_kpi_card("Total Scans", str(summary["total_scans"]), delta)
    with k2:
        delta = f"{chg['phishing_delta']:+d} vs prev {tf}" if chg else None
        _render_kpi_card("Phishing Detected", str(summary["phishing_detected"]), delta)
    with k3:
        delta = f"{chg['high_critical_delta']:+d} vs prev {tf}" if chg else None
        _render_kpi_card("High / Critical", str(summary["high_critical_count"]), delta)
    with k4:
        delta = f"{chg['avg_score_delta']:+.4f} vs prev {tf}" if chg else None
        _render_kpi_card(
            "Avg Model Score", f"{summary['avg_model_score']:.4f}", delta
        )

    st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)

    # Activity chart + Insights side by side
    col_chart, col_insights = st.columns([3, 2])
    with col_chart:
        _render_activity_section(session_id, tf)

    with col_insights:
        st.subheader("Prioritized Insights")
        insights = get_insights(session_id=session_id, time_range=tf.lower())
        if not insights:
            st.info("No actionable insights for the current window.")
        else:
            for idx, item in enumerate(insights):
                sev = item["severity"]
                badge = risk_badge_html(sev) if sev != "Info" else (
                    '<span class="ns-pill" style="color:#A5B4FC;'
                    'background:rgba(99,102,241,0.16);">ℹ️ Info</span>'
                )
                st.markdown(
                    f"""
                    <div class="ns-card">
                        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                            {badge}
                        </div>
                        <div style="font-weight:600;margin-top:8px;">{html.escape(item['title'])}</div>
                        <div class="ns-muted" style="font-size:0.84rem;margin-top:4px;">
                            {html.escape(item['reason'])}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                sid = item.get("scan_id")
                if sid is not None:
                    b1, b2, b3, b4, b5 = st.columns(5)
                    with b1:
                        if st.button("Open", key=f"ins_open_{idx}_{sid}", use_container_width=True):
                            st.session_state["inspect_scan_id"] = sid
                    with b2:
                        try:
                            pdf_data = build_pdf(sid, session_id=session_id)
                            st.download_button(
                                "PDF",
                                data=pdf_data,
                                file_name=f"NS-{sid:06d}.pdf",
                                mime="application/pdf",
                                key=f"ins_pdf_{idx}_{sid}",
                                use_container_width=True,
                            )
                        except Exception:
                            pass
                    with b3:
                        if st.button("Re-scan", key=f"ins_rescan_{idx}_{sid}", use_container_width=True):
                            rec = list_scans(session_id=session_id, page=1, page_size=100)["items"]
                            target = next((r for r in rec if r["id"] == sid), None)
                            if target:
                                try:
                                    run_scan(
                                        session_id=session_id,
                                        scan_type=target["type"],
                                        raw_input=target["input_text"],
                                        is_demo=target["is_demo"],
                                        rate_timestamps=st.session_state.get("scan_timestamps"),
                                    )
                                    st.rerun()
                                except Exception as exc:
                                    st.error(str(exc))
                    with b4:
                        if st.button("Review", key=f"ins_rev_{idx}_{sid}", use_container_width=True):
                            set_status(sid, "reviewed", session_id=session_id)
                            st.rerun()
                    with b5:
                        if st.button("Delete", key=f"ins_del_{idx}_{sid}", use_container_width=True):
                            delete_scan(sid, session_id=session_id)
                            st.rerun()

    st.subheader("Latest Scans")
    latest = list_scans(session_id=session_id, page=1, page_size=8, sort="timestamp_desc")["items"]
    if latest:
        preview_rows = [
            {
                "Scan ID": r["short_id"],
                "Type": r["type"].upper(),
                "Prediction": r["prediction"],
                "Risk": r["risk_category"],
                "Model Score": round(r["model_score"], 4),
                "Status": r["status"].capitalize(),
                "Demo": "Demo" if r["is_demo"] else "Live",
                "Timestamp": r["timestamp"],
                "Input Preview": r["input_text"][:70] + ("..." if len(r["input_text"]) > 70 else ""),
            }
            for r in latest
        ]
        st.dataframe(pd.DataFrame(preview_rows), use_container_width=True, hide_index=True)

    inspect_id = st.session_state.get("inspect_scan_id")
    if inspect_id is not None:
        open_scan_dialog(int(inspect_id), session_id)


main()

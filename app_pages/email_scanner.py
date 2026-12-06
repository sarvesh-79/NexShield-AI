"""Email Scanner page for NexShield AI."""

from __future__ import annotations

import streamlit as st

from app_core.components import render_page_header, render_result_card
from app_core.demo_samples import DEMO_SAMPLES
from app_core.ratelimit import RateLimitExceeded
from app_core.scanner import MAX_TEXT_LENGTH, health, run_scan


def _select_email_sample(value: str) -> None:
    """Callback to populate email_input_text before widget instantiation."""
    st.session_state["email_input_text"] = value
    st.session_state["email_input_is_demo"] = True


def main() -> None:
    session_id = st.session_state["session_id"]

    render_page_header(
        title="Email Scanner",
        subtitle="Analyze email body text for phishing, urgency cues, and suspicious indicators.",
        show_timeframe=False,
        primary_label="View Scan Results",
        primary_page="app_pages/scan_results.py",
    )

    if not health()["email_model_loaded"]:
        st.error("Email model is currently unavailable. Please verify models/email_model.joblib.")
        return

    if st.session_state.get("demo_mode", False):
        st.info("Demo mode active — click a fictional email sample below:")
        cols = st.columns(len(DEMO_SAMPLES["email"]))
        for idx, sample in enumerate(DEMO_SAMPLES["email"]):
            with cols[idx]:
                st.button(
                    sample["label"],
                    key=f"demo_email_{idx}",
                    on_click=_select_email_sample,
                    args=(sample["value"],),
                    use_container_width=True,
                )

    with st.form("email_scan_form", clear_on_submit=False):
        email_input = st.text_area(
            "Email body text",
            key="email_input_text",
            height=200,
            max_chars=MAX_TEXT_LENGTH,
            placeholder="Paste suspicious email body text here...",
            help=f"Maximum {MAX_TEXT_LENGTH:,} characters.",
        )
        submitted = st.form_submit_button("Scan Email", type="primary")

    if submitted:
        is_demo_submission = bool(st.session_state.pop("email_input_is_demo", False)) or bool(
            st.session_state.get("demo_mode", False)
        )
        try:
            with st.spinner("Masking indicators and scoring email text..."):
                scan = run_scan(
                    session_id=session_id,
                    scan_type="email",
                    raw_input=email_input,
                    is_demo=is_demo_submission,
                    rate_timestamps=st.session_state.get("scan_timestamps"),
                )
            st.session_state["last_email_scan"] = scan
        except (ValueError, RateLimitExceeded, RuntimeError) as exc:
            st.error(str(exc))

    last_scan = st.session_state.get("last_email_scan")
    if last_scan:
        st.divider()
        render_result_card(last_scan)
    else:
        st.caption("Paste an email body above and click Scan Email to inspect it.")


main()

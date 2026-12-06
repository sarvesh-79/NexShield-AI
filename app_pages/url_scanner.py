"""URL Scanner page for NexShield AI."""

from __future__ import annotations

import streamlit as st

from app_core.components import render_page_header, render_result_card
from app_core.demo_samples import DEMO_SAMPLES
from app_core.ratelimit import RateLimitExceeded
from app_core.scanner import MAX_URL_LENGTH, health, run_scan


def _select_url_sample(value: str) -> None:
    """Callback to populate url_input_text before widget instantiation."""
    st.session_state["url_input_text"] = value
    st.session_state["url_input_is_demo"] = True


def main() -> None:
    session_id = st.session_state["session_id"]

    render_page_header(
        title="URL Scanner",
        subtitle="Inspect suspicious links as untrusted text. URLs are never fetched, resolved, or opened.",
        show_timeframe=False,
        primary_label="View Scan Results",
        primary_page="app_pages/scan_results.py",
    )

    if not health()["url_model_loaded"]:
        st.error("URL model is currently unavailable. Please verify models/url_model.joblib.")
        return

    is_demo_submission = False
    if st.session_state.get("demo_mode", False):
        st.info("Demo mode active — click a fictional (.example / .test / .invalid) sample below:")
        cols = st.columns(len(DEMO_SAMPLES["url"]))
        for idx, sample in enumerate(DEMO_SAMPLES["url"]):
            with cols[idx]:
                st.button(
                    sample["label"],
                    key=f"demo_url_{idx}",
                    on_click=_select_url_sample,
                    args=(sample["value"],),
                    use_container_width=True,
                )

    with st.form("url_scan_form", clear_on_submit=False):
        url_input = st.text_input(
            "URL to inspect",
            key="url_input_text",
            max_chars=MAX_URL_LENGTH,
            placeholder="https://login-verify.example/auth/session",
            help=f"Maximum {MAX_URL_LENGTH:,} characters. Treated strictly as untrusted text.",
        )
        submitted = st.form_submit_button("Scan URL", type="primary")

    if submitted:
        is_demo_submission = bool(st.session_state.pop("url_input_is_demo", False)) or bool(
            st.session_state.get("demo_mode", False)
        )
        try:
            with st.spinner("Analyzing URL lexical and character n-gram features..."):
                scan = run_scan(
                    session_id=session_id,
                    scan_type="url",
                    raw_input=url_input,
                    is_demo=is_demo_submission,
                    rate_timestamps=st.session_state.get("scan_timestamps"),
                )
            st.session_state["last_url_scan"] = scan
        except (ValueError, RateLimitExceeded, RuntimeError) as exc:
            st.error(str(exc))

    last_scan = st.session_state.get("last_url_scan")
    if last_scan:
        st.divider()
        render_result_card(last_scan)
    else:
        st.caption("Enter a URL above and click Scan URL to inspect it safely.")


main()

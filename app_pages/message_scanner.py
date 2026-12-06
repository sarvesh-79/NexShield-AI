"""Message Scanner page for NexShield AI."""

from __future__ import annotations

import streamlit as st

from app_core.components import render_page_header, render_result_card
from app_core.demo_samples import DEMO_SAMPLES
from app_core.ratelimit import RateLimitExceeded
from app_core.scanner import MAX_TEXT_LENGTH, health, run_scan


def _select_msg_sample(value: str) -> None:
    """Callback to populate msg_input_text before widget instantiation."""
    st.session_state["msg_input_text"] = value
    st.session_state["msg_input_is_demo"] = True


def main() -> None:
    session_id = st.session_state["session_id"]

    render_page_header(
        title="Message Scanner",
        subtitle="Inspect SMS and chat messages (email model applied to messages).",
        show_timeframe=False,
        primary_label="View Scan Results",
        primary_page="app_pages/scan_results.py",
    )

    st.info("Model note: **email model applied to messages** (`predict_email` on short text).")

    if not health()["email_model_loaded"]:
        st.error("Email model is currently unavailable. Please verify models/email_model.joblib.")
        return

    if st.session_state.get("demo_mode", False):
        st.info("Demo mode active — click a fictional SMS/chat sample below:")
        cols = st.columns(len(DEMO_SAMPLES["message"]))
        for idx, sample in enumerate(DEMO_SAMPLES["message"]):
            with cols[idx]:
                st.button(
                    sample["label"],
                    key=f"demo_msg_{idx}",
                    on_click=_select_msg_sample,
                    args=(sample["value"],),
                    use_container_width=True,
                )

    with st.form("message_scan_form", clear_on_submit=False):
        msg_input = st.text_area(
            "SMS or chat message text",
            key="msg_input_text",
            height=160,
            max_chars=MAX_TEXT_LENGTH,
            placeholder="Paste SMS or chat message text here...",
            help=f"Maximum {MAX_TEXT_LENGTH:,} characters. Uses the email model applied to messages.",
        )
        submitted = st.form_submit_button("Scan Message", type="primary")

    if submitted:
        is_demo_submission = bool(st.session_state.pop("msg_input_is_demo", False)) or bool(
            st.session_state.get("demo_mode", False)
        )
        try:
            with st.spinner("Scoring message text (email model applied to messages)..."):
                scan = run_scan(
                    session_id=session_id,
                    scan_type="message",
                    raw_input=msg_input,
                    is_demo=is_demo_submission,
                    rate_timestamps=st.session_state.get("scan_timestamps"),
                )
            st.session_state["last_msg_scan"] = scan
        except (ValueError, RateLimitExceeded, RuntimeError) as exc:
            st.error(str(exc))

    last_scan = st.session_state.get("last_msg_scan")
    if last_scan:
        st.divider()
        render_result_card(last_scan)
    else:
        st.caption("Paste a message above and click Scan Message to inspect it.")


main()

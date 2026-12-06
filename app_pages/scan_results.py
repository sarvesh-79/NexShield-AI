"""Scan Results history, filtering, and inspection dialog for NexShield AI."""

from __future__ import annotations

from datetime import date, timedelta

import pandas as pd
import streamlit as st

from app_core.components import open_scan_dialog, render_page_header
from app_core.db import clear_all, list_scans


def main() -> None:
    session_id = st.session_state["session_id"]

    render_page_header(
        title="Scan Results",
        subtitle="Search, filter, sort, and inspect session scan history.",
        show_timeframe=False,
        primary_label="New URL Scan",
        primary_page="app_pages/url_scanner.py",
    )

    # Search and Date Range
    col_search, col_dates, col_sort = st.columns([2, 2, 1])
    with col_search:
        search = st.text_input(
            "Search",
            key="sr_search",
            placeholder="Search by Scan ID (NS-...), input text, or explanation...",
        )
    with col_dates:
        use_dates = st.checkbox("Filter by date range", value=False, key="sr_use_dates")
        date_from_iso = None
        date_to_iso = None
        if use_dates:
            default_start = date.today() - timedelta(days=7)
            dr = st.date_input(
                "Date range",
                value=(default_start, date.today()),
                key="sr_date_range",
                label_visibility="collapsed",
            )
            if isinstance(dr, tuple) and len(dr) == 2:
                date_from_iso = f"{dr[0].isoformat()}T00:00:00Z"
                date_to_iso = f"{dr[1].isoformat()}T23:59:59Z"
    with col_sort:
        sort_options = {
            "Newest first": "timestamp_desc",
            "Oldest first": "timestamp_asc",
            "Highest score": "score_desc",
            "Lowest score": "score_asc",
            "Highest risk": "risk_desc",
            "Lowest risk": "risk_asc",
        }
        sort_label = st.selectbox("Sort by", options=list(sort_options.keys()), index=0, key="sr_sort")
        sort_key = sort_options[sort_label]

    # Pill Filters
    f1, f2, f3, f4 = st.columns(4)
    with f1:
        type_filter = st.pills(
            "Type",
            options=["All", "url", "email", "message"],
            default="All",
            key="sr_type_pill",
        )
    with f2:
        risk_filter = st.pills(
            "Risk",
            options=["All", "Critical", "High", "Medium", "Low"],
            default="All",
            key="sr_risk_pill",
        )
    with f3:
        pred_filter = st.pills(
            "Prediction",
            options=["All", "Phishing", "Legitimate"],
            default="All",
            key="sr_pred_pill",
        )
    with f4:
        status_filter = st.pills(
            "Status",
            options=["All", "new", "reviewed"],
            default="All",
            key="sr_status_pill",
        )

    page_size = 15
    page = int(st.session_state.get("sr_page", 1))

    result = list_scans(
        session_id=session_id,
        type=type_filter or "All",
        risk=risk_filter or "All",
        prediction=pred_filter or "All",
        status=status_filter or "All",
        search=search,
        date_from=date_from_iso,
        date_to=date_to_iso,
        sort=sort_key,
        page=page,
        page_size=page_size,
    )

    items = result["items"]
    total = result["total"]
    total_pages = result["total_pages"]

    # Header bar with count and Clear all history (with confirmation)
    bar_left, bar_right = st.columns([3, 1])
    with bar_left:
        st.caption(f"Showing {len(items)} of {total} scan(s) · Page {result['page']} of {total_pages}")
    with bar_right:
        if total > 0:
            if not st.session_state.get("confirm_clear_all", False):
                if st.button("Clear all history", key="sr_clear_all", use_container_width=True):
                    st.session_state["confirm_clear_all"] = True
                    st.rerun()
            else:
                c1, c2 = st.columns(2)
                with c1:
                    if st.button("Confirm clear", type="primary", key="sr_confirm_clear", use_container_width=True):
                        clear_all(session_id)
                        st.session_state["confirm_clear_all"] = False
                        st.session_state["sr_page"] = 1
                        st.session_state.pop("inspect_scan_id", None)
                        st.rerun()
                with c2:
                    if st.button("Cancel", key="sr_cancel_clear", use_container_width=True):
                        st.session_state["confirm_clear_all"] = False
                        st.rerun()

    if not items:
        st.info("No scans match your current filters. Try clearing filters or running a new scan.")
        return

    table_rows = [
        {
            "ID": r["short_id"],
            "Type": r["type"].upper(),
            "Prediction": r["prediction"],
            "Risk": r["risk_category"],
            "Model Score": round(r["model_score"], 4),
            "Status": r["status"].capitalize(),
            "Tag": "Demo" if r["is_demo"] else "Live",
            "Timestamp (UTC)": r["timestamp"],
            "Input": r["input_text"][:80] + ("..." if len(r["input_text"]) > 80 else ""),
        }
        for r in items
    ]
    df = pd.DataFrame(table_rows)

    st.caption("Select a row to open the inspection dialog (press Esc or Close to dismiss).")
    event = st.dataframe(
        df,
        use_container_width=True,
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
        key="scan_results_table",
    )

    selected_rows = event.selection.rows if event and hasattr(event, "selection") else []
    if selected_rows:
        chosen = items[selected_rows[0]]
        open_scan_dialog(chosen["id"], session_id)

    # Pagination controls
    if total_pages > 1:
        p1, p2, p3 = st.columns([1, 2, 1])
        with p1:
            if st.button("Previous", disabled=page <= 1, key="sr_prev_page", use_container_width=True):
                st.session_state["sr_page"] = max(1, page - 1)
                st.rerun()
        with p2:
            st.markdown(
                f"<div style='text-align:center;padding-top:6px;' class='ns-muted'>"
                f"Page {page} of {total_pages}</div>",
                unsafe_allow_html=True,
            )
        with p3:
            if st.button("Next", disabled=page >= total_pages, key="sr_next_page", use_container_width=True):
                st.session_state["sr_page"] = min(total_pages, page + 1)
                st.rerun()


main()

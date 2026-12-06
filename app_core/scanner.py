"""Safe ML prediction wrapper and model caching for NexShield AI."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, MutableSequence

import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.predict import EMAIL_MODEL_PATH, URL_MODEL_PATH, _load_model, predict_email, predict_url
from app_core.db import create_scan
from app_core.ratelimit import check_and_record_scan

MAX_URL_LENGTH = 2048
MAX_TEXT_LENGTH = 20000


@st.cache_resource(show_spinner="Loading phishing detection models...")
def load_models() -> dict[str, Any]:
    """Load both joblib models once per server process."""
    url_ok = False
    email_ok = False
    errors: list[str] = []

    try:
        _load_model(URL_MODEL_PATH)
        url_ok = True
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(f"URL model failed to load: {exc}")

    try:
        _load_model(EMAIL_MODEL_PATH)
        email_ok = True
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(f"Email model failed to load: {exc}")

    return {
        "url_model_loaded": url_ok,
        "email_model_loaded": email_ok,
        "healthy": url_ok and email_ok,
        "error": "; ".join(errors) if errors else None,
    }


def health() -> dict[str, Any]:
    """Return whether both ML models loaded cleanly."""
    return load_models()


def validate_input(scan_type: str, raw_input: str) -> str:
    """Validate and normalize untrusted user input without touching the network."""
    if not isinstance(raw_input, str) or not raw_input.strip():
        raise ValueError("Input cannot be empty. Please enter text to scan.")
    cleaned = raw_input.strip()
    if scan_type == "url":
        if len(cleaned) > MAX_URL_LENGTH:
            raise ValueError(
                f"URL exceeds the maximum length of {MAX_URL_LENGTH:,} characters "
                f"(received {len(cleaned):,})."
            )
    elif scan_type in ("email", "message"):
        if len(cleaned) > MAX_TEXT_LENGTH:
            raise ValueError(
                f"Text exceeds the maximum length of {MAX_TEXT_LENGTH:,} characters "
                f"(received {len(cleaned):,})."
            )
    else:
        raise ValueError(f"Unsupported scan type: {scan_type}")
    return cleaned


def run_scan(
    session_id: str,
    scan_type: str,
    raw_input: str,
    is_demo: bool = False,
    rate_timestamps: MutableSequence[float] | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Validate input, enforce rate limit, invoke src/predict.py, and persist to SQLite."""
    cleaned = validate_input(scan_type, raw_input)

    status_info = health()
    if scan_type == "url" and not status_info["url_model_loaded"]:
        raise RuntimeError(status_info["error"] or "URL model is unavailable.")
    if scan_type in ("email", "message") and not status_info["email_model_loaded"]:
        raise RuntimeError(status_info["error"] or "Email model is unavailable.")

    if rate_timestamps is not None:
        check_and_record_scan(rate_timestamps)

    if scan_type == "url":
        result = predict_url(cleaned)
        score_note = result["score_note"]
    elif scan_type == "email":
        result = predict_email(cleaned)
        score_note = result["score_note"]
    else:
        result = predict_email(cleaned)
        score_note = (
            f"{result['score_note']} (email model applied to messages)"
        )

    return create_scan(
        session_id=session_id,
        scan_type=scan_type,
        input_text=cleaned,
        prediction=result["prediction"],
        model_score=result["model_score"],
        score_note=score_note,
        risk_category=result["risk_category"],
        explanation=result["explanation"],
        is_demo=is_demo,
        db_path=db_path,
    )

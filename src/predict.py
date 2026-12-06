"""Reusable prediction functions for NexShield AI (URL and Email phishing detection).

Provides:
- predict_url(url: str) -> dict
- predict_email(email_text: str) -> dict

Note: Model scores are uncalibrated classifier decision/logistic scores in [0, 1],
not guaranteed calibrated probabilities.
"""

from functools import lru_cache
from pathlib import Path
import joblib
import numpy as np

from src.email_features import mask_and_clean_email
from src.url_features import extract_single_url_features, FEATURE_NAMES

ROOT = Path(__file__).resolve().parent.parent
URL_MODEL_PATH = ROOT / "models" / "url_model.joblib"
EMAIL_MODEL_PATH = ROOT / "models" / "email_model.joblib"

URGENCY_PHRASES = (
    "urgent", "immediately", "verify your account", "suspend", "suspended",
    "click here", "confirm your", "unauthorized", "security alert", "password",
    "expire", "limited time", "act now", "billing", "invoice", "wire transfer",
)


def _risk_category(score: float) -> str:
    """Map an uncalibrated model score in [0, 1] to a risk category."""
    if score >= 0.85:
        return "Critical"
    if score >= 0.65:
        return "High"
    if score >= 0.40:
        return "Medium"
    return "Low"


@lru_cache(maxsize=2)
def _load_model(path: Path):
    if not path.exists():
        raise FileNotFoundError(f"Trained model not found at {path}")
    return joblib.load(path)


def predict_url(url: str) -> dict:
    """Predict whether a URL string is Phishing or Legitimate.

    Never visits or resolves the URL; treats it strictly as untrusted text.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url must be a non-empty string")

    clean_url = url.strip()
    model = _load_model(URL_MODEL_PATH)
    score = float(model.predict_proba([clean_url])[0, 1])
    pred_label = "Phishing" if score >= 0.5 else "Legitimate"

    # Build human-readable explanation from lexical indicators
    lex_vals = extract_single_url_features(clean_url)
    lex_map = dict(zip(FEATURE_NAMES, lex_vals))
    reasons = []
    if lex_map["has_ip_address"] > 0:
        reasons.append("uses raw IP address instead of domain name")
    if lex_map["suspicious_tld_flag"] > 0:
        reasons.append("uses a high-risk/low-cost TLD")
    if lex_map["suspicious_keyword_count"] > 0:
        reasons.append(f"contains {int(lex_map['suspicious_keyword_count'])} suspicious keyword(s)")
    if lex_map["num_subdomains"] >= 3:
        reasons.append(f"has {int(lex_map['num_subdomains'])} subdomains")
    if lex_map["url_length"] >= 75:
        reasons.append(f"long URL ({int(lex_map['url_length'])} chars)")
    if lex_map["num_at"] > 0 or lex_map["num_hyphens"] >= 3:
        reasons.append("contains obfuscation/delimiter patterns (@ or multiple hyphens)")

    if not reasons:
        reasons.append(
            "URL character n-gram patterns resemble phishing examples"
            if pred_label == "Phishing"
            else "URL structure and character patterns resemble legitimate domains"
        )

    return {
        "prediction": pred_label,
        "model_score": round(score, 4),
        "score_note": "Uncalibrated logistic model score (0-1); not a guaranteed probability.",
        "risk_category": _risk_category(score),
        "explanation": "; ".join(reasons),
    }


def predict_email(email_text: str) -> dict:
    """Predict whether an email body is Phishing or Legitimate."""
    if not isinstance(email_text, str) or not email_text.strip():
        raise ValueError("email_text must be a non-empty string")

    masked = mask_and_clean_email(email_text)
    model = _load_model(EMAIL_MODEL_PATH)
    score = float(model.predict_proba([masked])[0, 1])
    pred_label = "Phishing" if score >= 0.5 else "Legitimate"

    lower_raw = email_text.lower()
    matched_urgency = [p for p in URGENCY_PHRASES if p in lower_raw]
    url_count = masked.count("__URL__")
    email_count = masked.count("__EMAIL__")
    ip_count = masked.count("__IP__")

    reasons = []
    if matched_urgency:
        reasons.append(f"suspicious/urgent phrasing detected ({', '.join(matched_urgency[:4])})")
    if url_count > 0:
        reasons.append(f"contains {url_count} URL indicator(s)")
    if ip_count > 0:
        reasons.append(f"contains {ip_count} IP address indicator(s)")
    if email_count > 0:
        reasons.append(f"contains {email_count} embedded email address(es)")

    if not reasons:
        reasons.append(
            "email text n-gram patterns resemble phishing/spam examples"
            if pred_label == "Phishing"
            else "email text patterns resemble legitimate correspondence"
        )

    return {
        "prediction": pred_label,
        "model_score": round(score, 4),
        "score_note": "Uncalibrated logistic model score (0-1); not a guaranteed probability.",
        "risk_category": _risk_category(score),
        "explanation": "; ".join(reasons),
    }

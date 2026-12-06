"""Shared email text cleaning and placeholder masking for NexShield AI.

Masks URLs, email addresses, and IPv4 addresses with the same placeholders
used in the MeAJOR corpus ([URL], [EMAIL_ADDRESS], [IP_ADDRESS]) so that
Manar-ibr and MeAJOR datasets can be compared fairly and models trained on
one generalize consistently to raw email text at inference time.
"""

import re

URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
WHITESPACE_RE = re.compile(r"\s+")

# Normalize any MeAJOR-style or variant tags to consistent uppercase tokens
TAG_URL_RE = re.compile(r"\[URL\]", re.IGNORECASE)
TAG_EMAIL_RE = re.compile(r"\[EMAIL_ADDRESS\]", re.IGNORECASE)
TAG_IP_RE = re.compile(r"\[IP_ADDRESS\]", re.IGNORECASE)


def mask_and_clean_email(text: str) -> str:
    """Normalize whitespace and mask URLs, emails, and IPs with consistent placeholders."""
    if not isinstance(text, str):
        return ""
    s = text.strip()
    if not s:
        return ""
    s = URL_RE.sub(" [URL] ", s)
    s = EMAIL_RE.sub(" [EMAIL_ADDRESS] ", s)
    s = IP_RE.sub(" [IP_ADDRESS] ", s)
    s = TAG_URL_RE.sub(" __URL__ ", s)
    s = TAG_EMAIL_RE.sub(" __EMAIL__ ", s)
    s = TAG_IP_RE.sub(" __IP__ ", s)
    s = WHITESPACE_RE.sub(" ", s).strip()
    return s


def canonical_dedup_key(masked_text: str) -> str:
    """Lowercase, strip punctuation-only noise for exact/near-duplicate comparison."""
    return masked_text.lower().strip()

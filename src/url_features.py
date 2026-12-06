"""Stateless URL lexical & structural feature extractor for NexShield AI.

Extracts URL-intrinsic characteristics without making any network requests.
Never visits or resolves any URLs.
"""

import re
from urllib.parse import urlparse
import numpy as np
import tldextract
from sklearn.base import BaseEstimator, TransformerMixin

EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

IP_PATTERN = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "win", "vip", "icu",
    "buzz", "club", "work", "click", "link", "live", "online", "site",
}
SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "bank", "paypal", "apple", "microsoft", "wallet", "crypto", "claim",
    "suspend", "security", "auth", "webscr", "password", "billing",
)


def extract_single_url_features(url: str) -> list[float]:
    """Compute numeric lexical & structural features for a single URL string."""
    u = str(url).strip()
    u_lower = u.lower()
    parsed = urlparse(u if "://" in u else f"http://{u}")
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    ext = EXTRACTOR(u)
    subdomain = ext.subdomain or ""
    num_subdomains = len([s for s in subdomain.split(".") if s]) if subdomain else 0

    url_len = float(len(u))
    num_digits = sum(c.isdigit() for c in u)

    return [
        url_len,
        float(len(host)),
        float(len(path)),
        float(len(query)),
        float(u.count(".")),
        float(u.count("-")),
        float(u.count("_")),
        float(u.count("/")),
        float(u.count("?")),
        float(u.count("=")),
        float(u.count("@")),
        float(u.count("&")),
        float(u.count("%")),
        float(num_digits),
        float(num_digits / max(len(u), 1)),
        1.0 if IP_PATTERN.match(host) else 0.0,
        float(num_subdomains),
        1.0 if (ext.suffix or "").lower() in SUSPICIOUS_TLDS else 0.0,
        float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in u_lower)),
    ]


FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_question",
    "num_equals",
    "num_at",
    "num_ampersand",
    "num_percent",
    "num_digits",
    "digit_ratio",
    "has_ip_address",
    "num_subdomains",
    "suspicious_tld_flag",
    "suspicious_keyword_count",
]


SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)


class UrlSchemeStripper(BaseEstimator, TransformerMixin):
    """Strip http:// or https:// scheme so char TF-IDF is scheme-invariant."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return [SCHEME_RE.sub("", str(u).strip()) for u in X]


class UrlLexicalTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer converting an iterable of URLs into a 2D float array."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return np.array([extract_single_url_features(u) for u in X], dtype=np.float64)

    def get_feature_names_out(self, input_features=None):
        return np.array(FEATURE_NAMES)

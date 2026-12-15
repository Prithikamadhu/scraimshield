"""
Shared Lexical URL Feature Extractor for Day 2 ML Training and Inference.

Computes deterministic structural and lexical features directly from raw URL
strings without fetching external pages, ensuring identical feature behavior
during PhiUSIIL training and live FastAPI inference.
"""

from __future__ import annotations

import re
from typing import Dict, List
from urllib.parse import urlparse

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

IP_HOST_PATTERN = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}$|^\[?[0-9a-fA-F:]+\]?$"
)

URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
    }
)

SUSPICIOUS_TLDS = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "club",
        "work",
        "ru",
        "buzz",
        "icu",
        "cam",
        "rest",
        "fit",
    }
)

SUSPICIOUS_URL_KEYWORDS = (
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "bank",
    "confirm",
    "signin",
    "kyc",
    "otp",
    "wallet",
    "support",
    "unlock",
    "refund",
)

FEATURE_NAMES: List[str] = [
    "url_length",
    "domain_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "digit_ratio",
    "num_special_chars",
    "has_ip_address",
    "is_https",
    "num_subdomains",
    "has_at_symbol",
    "has_double_slash_in_path",
    "is_url_shortener",
    "has_suspicious_tld",
    "suspicious_keyword_count",
]


def normalize_url(raw_url: str) -> str:
    """Normalize a URL string by adding http:// scheme if missing."""
    cleaned = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = "http://" + cleaned
    return cleaned


def extract_registered_domain(host: str) -> str:
    """Extract base domain (e.g. 'login.paypal.com' -> 'paypal.com') for Tranco lookup."""
    host_clean = host.lower().strip().split(":")[0]
    if host_clean.startswith("www."):
        host_clean = host_clean[4:]
    parts = [p for p in host_clean.split(".") if p]
    if len(parts) <= 2:
        return host_clean
    # Handle common two-part public suffixes like .co.uk, .org.in, .com.au
    if parts[-1] in {"uk", "in", "au", "jp", "nz", "za", "br"} and parts[-2] in {
        "co",
        "org",
        "gov",
        "ac",
        "net",
        "edu",
        "com",
    } and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_url_lexical_features(raw_url: str) -> Dict[str, float]:
    """Extract numeric lexical features and security flags from a URL."""
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    host = (parsed.netloc or "").split("@")[-1].split(":")[0].lower()
    path_and_query = (parsed.path or "") + (("?" + parsed.query) if parsed.query else "")
    url_lower = url.lower()

    url_length = len(url)
    domain_length = len(host)
    path_length = len(path_and_query)
    num_dots = host.count(".")
    num_hyphens = url.count("-")
    num_digits = sum(ch.isdigit() for ch in url)
    digit_ratio = num_digits / max(url_length, 1)
    num_special_chars = sum(ch in "@?=&%$_~!" for ch in url)
    has_ip_address = 1.0 if IP_HOST_PATTERN.match(host) else 0.0
    is_https = 1.0 if parsed.scheme.lower() == "https" else 0.0

    host_parts = [p for p in host.split(".") if p]
    if host_parts and host_parts[0] == "www":
        host_parts = host_parts[1:]
    num_subdomains = float(max(0, len(host_parts) - 2)) if not has_ip_address else 0.0

    tld = host_parts[-1] if host_parts else ""
    has_at_symbol = 1.0 if "@" in url else 0.0
    has_double_slash_in_path = 1.0 if "//" in (parsed.path or "") else 0.0
    reg_domain = extract_registered_domain(host)
    is_url_shortener = 1.0 if (host in URL_SHORTENERS or reg_domain in URL_SHORTENERS) else 0.0
    has_suspicious_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0
    suspicious_keyword_count = float(
        sum(1 for kw in SUSPICIOUS_URL_KEYWORDS if kw in url_lower)
    )

    return {
        "url_length": float(url_length),
        "domain_length": float(domain_length),
        "path_length": float(path_length),
        "num_dots": float(num_dots),
        "num_hyphens": float(num_hyphens),
        "num_digits": float(num_digits),
        "digit_ratio": float(digit_ratio),
        "num_special_chars": float(num_special_chars),
        "has_ip_address": has_ip_address,
        "is_https": is_https,
        "num_subdomains": num_subdomains,
        "has_at_symbol": has_at_symbol,
        "has_double_slash_in_path": has_double_slash_in_path,
        "is_url_shortener": is_url_shortener,
        "has_suspicious_tld": has_suspicious_tld,
        "suspicious_keyword_count": suspicious_keyword_count,
    }


def describe_url_flags(raw_url: str) -> List[str]:
    """Return human-readable lexical risk flags observed in a URL."""
    feats = extract_url_lexical_features(raw_url)
    flags: List[str] = []
    if feats["is_https"] == 0.0:
        flags.append("Not using HTTPS")
    if feats["has_ip_address"] == 1.0:
        flags.append("Raw IP address used instead of domain name")
    if feats["is_url_shortener"] == 1.0:
        flags.append("Known URL shortener masks final destination")
    if feats["has_suspicious_tld"] == 1.0:
        flags.append("High-risk or commonly abused top-level domain")
    if feats["has_at_symbol"] == 1.0:
        flags.append("Contains '@' symbol (credential/host obfuscation)")
    if feats["has_double_slash_in_path"] == 1.0:
        flags.append("Contains '//' redirect pattern in path")
    if feats["num_subdomains"] >= 2:
        flags.append("Multiple nested subdomains")
    if feats["num_hyphens"] >= 3:
        flags.append("Excessive hyphens in URL")
    if feats["url_length"] >= 75:
        flags.append("Unusually long URL")
    if feats["suspicious_keyword_count"] >= 1:
        flags.append("Contains sensitive phishing keywords (login/verify/bank/kyc)")
    return flags


class UrlLexicalTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn compatible transformer converting URL strings to feature matrix."""

    def fit(self, X, y=None):
        return self

    def transform(self, X) -> np.ndarray:
        rows = []
        for url in X:
            feats = extract_url_lexical_features(str(url))
            rows.append([feats[name] for name in FEATURE_NAMES])
        return np.asarray(rows, dtype=np.float64)

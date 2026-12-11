"""URL normalization and lexical/structural feature extraction."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import urlparse

SHORTENING_SERVICES = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "goo.gl",
        "t.co",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "mcaf.ee",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "rb.gy",
        "tiny.cc",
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
        "click",
        "link",
        "work",
        "zip",
        "mov",
        "rest",
        "surf",
        "buzz",
        "icu",
        "club",
        "online",
        "site",
        "live",
        "info",
    }
)

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "banking",
    "paypal",
    "wallet",
    "password",
    "credential",
    "suspend",
    "locked",
    "unlock",
    "webscr",
    "recover",
    "auth",
    "billing",
    "invoice",
    "support",
    "service",
)

FEATURE_NAMES: list[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_digits",
    "digit_ratio",
    "num_subdomains",
    "has_at_symbol",
    "has_ip_address",
    "is_https",
    "has_double_slash_redirect",
    "has_prefix_suffix_dash",
    "has_shortening_service",
    "has_suspicious_tld",
    "suspicious_keyword_count",
    "hostname_entropy",
    "path_depth",
    "has_port",
    "has_punycode",
]

_HEX_IP_RE = re.compile(r"^(0x[0-9a-f]+|\d+)$", re.IGNORECASE)


def normalize_url(raw_url: str) -> str:
    """Strip whitespace and ensure a scheme is present for reliable parsing."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")
    if "://" not in cleaned:
        cleaned = f"http://{cleaned}"
    parsed = urlparse(cleaned)
    if not parsed.netloc:
        raise ValueError(f"Invalid URL: '{raw_url}'")
    return cleaned


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip_hostname(hostname: str) -> bool:
    """Return True if hostname is an IPv4/IPv6 literal or integer/hex IP."""
    host = hostname.strip("[]")
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_HEX_IP_RE.match(host))


def _strip_port(netloc: str) -> tuple[str, bool]:
    """Extract lowercase hostname without credentials and detect explicit port."""
    host_part = netloc.rsplit("@", 1)[-1]
    if host_part.startswith("["):
        end_bracket = host_part.find("]")
        if end_bracket != -1:
            hostname = host_part[1:end_bracket].lower()
            remainder = host_part[end_bracket + 1 :]
            return hostname, remainder.startswith(":")
    if ":" in host_part:
        hostname, port_str = host_part.rsplit(":", 1)
        return hostname.lower(), bool(port_str)
    return host_part.lower(), False


def extract_features(raw_url: str) -> dict[str, float]:
    """Extract numeric URL features used by the Random Forest model."""
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    hostname, has_port = _strip_port(parsed.netloc)
    path = parsed.path or ""
    query = parsed.query or ""

    url_lower = url.lower()
    num_digits = sum(ch.isdigit() for ch in url)
    url_len = len(url)

    is_ip = _is_ip_hostname(hostname)
    labels = [part for part in hostname.split(".") if part]
    tld = labels[-1] if len(labels) >= 2 and not is_ip else ""
    num_subdomains = max(0, len(labels) - 2) if not is_ip else 0

    scheme_end = url.find("://") + 3
    has_redirect = 1 if "//" in url[scheme_end:] else 0

    path_segments = [seg for seg in path.split("/") if seg]
    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)

    return {
        "url_length": float(url_len),
        "hostname_length": float(len(hostname)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_dots": float(url.count(".")),
        "num_hyphens": float(url.count("-")),
        "num_underscores": float(url.count("_")),
        "num_slashes": float(url.count("/")),
        "num_digits": float(num_digits),
        "digit_ratio": round(num_digits / max(url_len, 1), 4),
        "num_subdomains": float(num_subdomains),
        "has_at_symbol": 1.0 if "@" in parsed.netloc or "@" in url else 0.0,
        "has_ip_address": 1.0 if is_ip else 0.0,
        "is_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "has_double_slash_redirect": float(has_redirect),
        "has_prefix_suffix_dash": 1.0 if "-" in hostname else 0.0,
        "has_shortening_service": 1.0 if hostname in SHORTENING_SERVICES else 0.0,
        "has_suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "suspicious_keyword_count": float(keyword_hits),
        "hostname_entropy": round(_shannon_entropy(hostname), 4),
        "path_depth": float(len(path_segments)),
        "has_port": 1.0 if has_port else 0.0,
        "has_punycode": 1.0 if "xn--" in hostname else 0.0,
    }


def feature_vector(raw_url: str) -> list[float]:
    """Return ordered feature vector aligned with FEATURE_NAMES."""
    feats = extract_features(raw_url)
    return [feats[name] for name in FEATURE_NAMES]


def analyze_url_signals(features: dict[str, float]) -> list[dict[str, Any]]:
    """Build human-readable risk signals from extracted URL features."""
    signals: list[dict[str, Any]] = []

    def add(label: str, detail: str, severity: str) -> None:
        signals.append({"label": label, "detail": detail, "severity": severity})

    if features["has_ip_address"]:
        add("IP-Based Host", "Uses a raw IP address instead of a domain name.", "high")
    if features["has_at_symbol"]:
        add("Embedded '@' Symbol", "May obscure the true destination host.", "high")
    if features["has_punycode"]:
        add("Punycode Domain", "Contains 'xn--' IDN encoding often used in homograph attacks.", "high")
    if features["has_shortening_service"]:
        add("URL Shortener", "Masks the final destination domain.", "medium")
    if features["has_suspicious_tld"]:
        add("High-Risk TLD", "Uses a top-level domain frequently abused in phishing campaigns.", "medium")
    if features["has_prefix_suffix_dash"]:
        add("Hyphenated Domain", "Domain contains '-' which is common in lookalike domains.", "medium")
    if features["suspicious_keyword_count"] >= 2:
        add(
            "Credential / Brand Keywords",
            f"Detected {int(features['suspicious_keyword_count'])} sensitive keywords in URL.",
            "medium",
        )
    if features["num_subdomains"] >= 3:
        add("Deep Subdomain Nesting", f"Hostname has {int(features['num_subdomains'])} subdomains.", "medium")
    if not features["is_https"]:
        add("No HTTPS", "Connection does not use TLS/HTTPS.", "low")
    if features["url_length"] > 75:
        add("Long URL", f"URL length is {int(features['url_length'])} characters.", "low")
    if features["has_double_slash_redirect"]:
        add("Extra '//' Redirect", "Unexpected '//' found inside URL path or query.", "medium")
    if features["has_port"]:
        add("Explicit Port", "URL specifies a custom port number.", "low")

    if not signals:
        add("Clean Lexical Structure", "No common phishing URL indicators detected.", "safe")

    return signals

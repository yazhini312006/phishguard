"""Generate a balanced, realistic URL dataset for phishing detection training."""

from __future__ import annotations

import csv
import random
from pathlib import Path

OUTPUT_PATH = Path(__file__).resolve().parent.parent / "data" / "urls_dataset.csv"

LEGIT_DOMAINS = [
    "google.com",
    "github.com",
    "wikipedia.org",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "stackoverflow.com",
    "python.org",
    "mozilla.org",
    "nytimes.com",
    "bbc.co.uk",
    "mit.edu",
    "stanford.edu",
    "cloudflare.com",
    "linkedin.com",
    "reddit.com",
    "youtube.com",
    "openai.com",
    "kaggle.com",
    "coursera.org",
    "khanacademy.org",
    "w3.org",
    "debian.org",
    "ubuntu.com",
    "oracle.com",
    "ibm.com",
    "ieee.org",
    "acm.org",
    "nih.gov",
    "usa.gov",
    "stripe.com",
    "shopify.com",
    "dropbox.com",
    "notion.so",
    "scikit-learn.org",
    "merriam-webster.com",
    "t-mobile.com",
    "coca-cola.com",
    "hugging-face.co",
    "digital-ocean.com",
    "microsoftonline.com",
]

LEGIT_SUBDOMAINS = [
    "",
    "www.",
    "docs.",
    "en.",
    "support.",
    "blog.",
    "learn.",
    "api.",
    "shop.",
    "mail.",
    "accounts.",
    "login.",
]

LEGIT_PATHS = [
    "",
    "/",
    "/about",
    "/pricing",
    "/login",
    "/signin",
    "/account/settings",
    "/docs/getting-started",
    "/stable/modules/ensemble.html",
    "/blog/machine-learning-overview",
    "/search?q=python+random+forest",
    "/products/electronics/laptop-stand",
    "/wiki/Phishing",
    "/users/profile",
    "/articles/2026/security-best-practices",
    "/courses/data-science",
    "/help/contact-us",
    "/releases/v2-4-0",
    "/datasets/cybersecurity?page=2&sort=popular",
    "/watch?v=dQw4w9WgXcQ",
    "/issues/142",
]

TARGET_BRANDS = [
    "paypal",
    "amazon",
    "microsoft",
    "apple",
    "google",
    "netflix",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "dropbox",
    "facebook",
    "instagram",
    "linkedin",
    "dhl",
    "fedex",
    "binance",
    "coinbase",
]

PHISH_TOKENS = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "confirm",
    "signin",
    "banking",
    "wallet",
    "password",
    "suspend",
    "unlock",
    "billing",
    "auth",
    "webscr",
]

PHISH_TLDS = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "icu", "online", "site", "info", "com"]

SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "cutt.ly", "rb.gy"]


def _random_slug(rng: random.Random, min_len: int = 6, max_len: int = 12) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    length = rng.randint(min_len, max_len)
    return "".join(rng.choice(alphabet) for _ in range(length))


def _make_legitimate_url(rng: random.Random) -> str:
    scheme = "https" if rng.random() < 0.9 else "http"
    sub = rng.choice(LEGIT_SUBDOMAINS)
    domain = rng.choice(LEGIT_DOMAINS)
    path = rng.choice(LEGIT_PATHS)
    if rng.random() < 0.2:
        path = f"/article/{rng.randint(100, 9999)}/{_random_slug(rng, 5, 10)}"
    return f"{scheme}://{sub}{domain}{path}"


def _make_phishing_url(rng: random.Random) -> str:
    pattern = rng.choice(
        [
            "brand_hyphen_tld",
            "deep_subdomain",
            "ip_host",
            "at_redirect",
            "shortener",
            "punycode",
            "high_entropy_login",
            "double_slash_path",
        ]
    )
    brand = rng.choice(TARGET_BRANDS)
    tok1, tok2 = rng.sample(PHISH_TOKENS, 2)
    scheme = "http" if rng.random() < 0.72 else "https"

    if pattern == "brand_hyphen_tld":
        tld = rng.choice(PHISH_TLDS)
        host = f"{brand}-{tok1}-{tok2}.{tld}"
        path = f"/{tok1}/{tok2}.php?session={_random_slug(rng, 10, 16)}"
        return f"{scheme}://{host}{path}"

    if pattern == "deep_subdomain":
        tld = rng.choice(PHISH_TLDS)
        host = f"{brand}.{tok1}.{tok2}.support-{_random_slug(rng, 4, 6)}.{tld}"
        path = f"/auth/{brand}/confirm?id={rng.randint(10000, 999999)}"
        return f"{scheme}://{host}{path}"

    if pattern == "ip_host":
        ip = f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        port = f":{rng.choice([8080, 8443, 3000])}" if rng.random() < 0.35 else ""
        return f"http://{ip}{port}/{brand}/{tok1}/{tok2}.html"

    if pattern == "at_redirect":
        tld = rng.choice(PHISH_TLDS)
        return f"http://www.{brand}.com@{_random_slug(rng, 6, 10)}.{tld}/{tok1}?user={_random_slug(rng, 6, 8)}"

    if pattern == "shortener":
        short_host = rng.choice(SHORTENERS)
        short_scheme = "https" if rng.random() < 0.5 else "http"
        return f"{short_scheme}://{short_host}/{_random_slug(rng, 6, 8)}"

    if pattern == "punycode":
        tld = rng.choice(["com", "net", "xyz", "top"])
        return f"{scheme}://xn--{brand[:4]}-{_random_slug(rng, 4, 6)}.{tld}/{tok1}/{tok2}"

    if pattern == "high_entropy_login":
        tld = rng.choice(PHISH_TLDS)
        noise = _random_slug(rng, 10, 18)
        return f"{scheme}://{noise}-{brand}.{tld}/webscr?cmd=_{tok1}&token={_random_slug(rng, 12, 20)}"

    # double_slash_path
    tld = rng.choice(PHISH_TLDS)
    return f"http://{tok1}-{brand}.{tld}//redirect//{tok2}/{brand}/verify"


def generate_dataset(samples_per_class: int = 2000, seed: int = 42) -> Path:
    """Create balanced CSV dataset with 'url' and 'label' (0=legit, 1=phishing)."""
    rng = random.Random(seed)
    rows: list[tuple[str, int]] = []
    seen: set[str] = set()

    while sum(1 for _, lbl in rows if lbl == 0) < samples_per_class:
        url = _make_legitimate_url(rng)
        if url not in seen:
            seen.add(url)
            rows.append((url, 0))

    while sum(1 for _, lbl in rows if lbl == 1) < samples_per_class:
        url = _make_phishing_url(rng)
        if url not in seen:
            seen.add(url)
            rows.append((url, 1))

    rng.shuffle(rows)
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT_PATH.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["url", "label"])
        writer.writerows(rows)

    return OUTPUT_PATH


if __name__ == "__main__":
    path = generate_dataset()
    print(f"Generated dataset at {path}")

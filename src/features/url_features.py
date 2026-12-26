import math
import re
import ipaddress
import pandas as pd
import tldextract

from collections import Counter
from urllib.parse import urlsplit


# Use the bundled public suffix list without network requests
extractor = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True
)

SECURITY_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "secure",
    "account",
    "update",
    "password",
    "payment"
)


def calculate_entropy(text):
    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def is_ip_address(hostname):
    try:
        ipaddress.ip_address(hostname)
        return 1

    except ValueError:
        return 0


def extract_url_features(url):
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")

    url = url.strip()
    parsed = urlsplit(url)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported")

    if not parsed.hostname:
        raise ValueError("URL does not contain a valid hostname")

    hostname = parsed.hostname.lower().rstrip(".")
    path = parsed.path
    query = parsed.query
    fragment = parsed.fragment

    domain_info = extractor(hostname)

    ip_flag = is_ip_address(hostname)

    # Character ratios
    digit_ratio = sum(
        c.isdigit() for c in url
    ) / len(url)

    hostname_digit_ratio = sum(
        c.isdigit() for c in hostname
    ) / len(hostname)

    special_char_ratio = sum(
        not c.isalnum() for c in url
    ) / len(url)

    keyword_count = sum(
        keyword in url.lower()
        for keyword in SECURITY_KEYWORDS
    )

    # Detect explicitly specified ports
    authority = parsed.netloc.rsplit("@", 1)[-1]

    if authority.startswith("["):
        has_port = int("]:" in authority)
    else:
        has_port = int(":" in authority)

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "fragment_length": len(fragment),

        "subdomain_count": (
            len(domain_info.subdomain.split("."))
            if domain_info.subdomain and not ip_flag
            else 0
        ),

        "path_depth": len([
            part for part in path.split("/")
            if part
        ]),

        "query_parameter_count": (
            query.count("&") + 1 if query else 0
        ),

        "digit_ratio": digit_ratio,
        "hostname_digit_ratio": hostname_digit_ratio,
        "special_char_ratio": special_char_ratio,

        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_count": url.count("@"),

        "encoded_character_count": len(
            re.findall(r"%[0-9a-fA-F]{2}", url)
        ),

        "hostname_hyphen_count": hostname.count("-"),

        "has_https": int(parsed.scheme.lower() == "https"),
        "has_ip_address": ip_flag,
        "has_userinfo": int(parsed.username is not None),
        "has_explicit_port": has_port,

        "has_punycode": int(
            any(
                part.startswith("xn--")
                for part in hostname.split(".")
            )
        ),

        "has_non_ascii": int(
            any(ord(c) > 127 for c in url)
        ),

        "security_keyword_count": keyword_count,

        "url_entropy": calculate_entropy(url),
        "hostname_entropy": calculate_entropy(hostname),

        "suffix_length": len(domain_info.suffix)
    }

    return features


# Define the feature schema once
FEATURE_NAMES = tuple(
    extract_url_features("https://example.com").keys()
)


def transform_urls(urls):
    if isinstance(urls, str):
        raise TypeError("Provide a collection of URLs")

    return pd.DataFrame(
        [extract_url_features(url) for url in urls],
        columns=FEATURE_NAMES
    )
import numpy as np
import pytest

from src.features.url_features import (
    extract_url_features,
    transform_urls,
    FEATURE_NAMES
)


def test_feature_count():
    features = extract_url_features(
        "https://example.com"
    )

    assert len(features) == 26


def test_https_detection():
    features = extract_url_features(
        "https://example.com"
    )

    assert features["has_https"] == 1


def test_feature_consistency():

    urls = [
        "https://example.com",
        "http://example.org",
        "https://example.net/account"
    ]

    features = transform_urls(urls)

    assert features.shape == (3, 26)
    assert tuple(features.columns) == FEATURE_NAMES
    assert np.isfinite(features.to_numpy()).all()


def test_invalid_url():
    with pytest.raises(ValueError):
        extract_url_features("not-a-url")


def test_ip_detection():
    features = extract_url_features(
        "http://192.0.2.1"
    )

    assert features["has_ip_address"] == 1
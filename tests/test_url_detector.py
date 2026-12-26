import numpy as np
import pytest

from src.detectors.url_detector import URLDetector, risk_tier, validate_url


class StubURLModel:
    classes_ = np.array([0, 1])

    def predict_proba(self, urls):
        scores = np.full(len(urls), 0.72)
        return np.column_stack((1 - scores, scores))


class IdentityCalibrator:
    classes_ = np.array([0, 1])

    def predict_proba(self, logits):
        scores = 1 / (1 + np.exp(-logits[:, 0]))
        return np.column_stack((1 - scores, scores))


@pytest.fixture
def config():
    return {
        "positive_class": 1,
        "score_transform": "clipped_logit",
        "clip_epsilon": 1e-6,
        "warning_threshold": 0.67,
        "high_risk_threshold": 0.80
    }


def test_threshold_boundaries():
    assert risk_tier(0.66, 0.67, 0.8) == "LOW_RISK"
    assert risk_tier(0.67, 0.67, 0.8) == "SUSPICIOUS"
    assert risk_tier(0.8, 0.67, 0.8) == "HIGH_RISK"


def test_disabled_high_risk_tier():
    assert risk_tier(0.99, 0.67, None) == "SUSPICIOUS"


def test_predict_preserves_calibrated_score(config):
    detector = URLDetector(StubURLModel(), IdentityCalibrator(), config)
    result = detector.predict("https://example.com")
    assert result["raw_score"] == pytest.approx(0.72)
    assert result["calibrated_score"] == pytest.approx(0.72)
    assert result["risk_level"] == "SUSPICIOUS"
    assert result["source"] == "url_only"


def test_batch_consistency(config):
    detector = URLDetector(StubURLModel(), IdentityCalibrator(), config)
    results = detector.predict_batch(["https://example.com", "http://example.org"])
    assert len(results) == 2
    assert results[0] == results[1]
    assert detector.predict_batch([]) == []


def test_validate_preserves_url_representation():
    assert validate_url("  https://www.example.com/Account  ") == "https://www.example.com/Account"


@pytest.mark.parametrize("value", [
    "", "example.com", "ftp://example.com", "https://",
    "https://example.com:99999", "https://exa mple.com",
    "https://example.com/\tfoo", "https://."
])
def test_reject_invalid_urls(value):
    with pytest.raises(ValueError):
        validate_url(value)


def test_invalid_threshold_order(config):
    config["high_risk_threshold"] = config["warning_threshold"]
    with pytest.raises(ValueError):
        URLDetector(StubURLModel(), IdentityCalibrator(), config)


def test_batch_rejects_plain_string(config):
    detector = URLDetector(StubURLModel(), IdentityCalibrator(), config)
    with pytest.raises(TypeError):
        detector.predict_batch("https://example.com")

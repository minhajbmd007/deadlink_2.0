"""Offline URL-only risk scoring using locally trained, trusted artifacts.

A low score does not establish that a website is safe. This module performs
no network requests and does not implement automatic blocking.
"""

import argparse
import json
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np


MAX_URL_LENGTH = 8192
DEFAULT_MODEL_DIR = Path(__file__).resolve().parents[2] / "models"


def validate_url(url: str) -> str:
    """Accept an absolute HTTP(S) URL, preserving its lexical representation."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("A non-empty URL string is required.")

    url = url.strip()
    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"URL must contain at most {MAX_URL_LENGTH} characters.")

    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("URL contains unsupported whitespace or control characters.")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        # Accessing .port also detects malformed or out-of-range ports.
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("Malformed URL authority.") from exc

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Provide an absolute HTTP or HTTPS URL.")

    if not hostname or not hostname.rstrip("."):
        raise ValueError("URL does not have a hostname.")

    return url


def risk_tier(calibrated_score: float, warning: float, high: float | None) -> str:
    """Apply the exact warning thresholds from the saved configuration."""
    if high is not None and calibrated_score >= high:
        return "HIGH_RISK"
    if calibrated_score >= warning:
        return "SUSPICIOUS"
    return "LOW_RISK"


def _positive_scores(model, inputs, positive_class: int) -> np.ndarray:
    classes = list(model.classes_)
    if positive_class not in classes:
        raise ValueError("The fitted model lacks the configured positive class.")

    scores = np.asarray(model.predict_proba(inputs)[:, classes.index(positive_class)], dtype=float)

    if not np.isfinite(scores).all() or np.any((scores < 0) | (scores > 1)):
        raise ValueError("Model returned invalid scores.")

    return scores


class URLDetector:
    """Score raw URLs with a trained pipeline, score calibrator and frozen thresholds."""

    def __init__(self, model, calibrator, config: dict):
        self.model = model
        self.calibrator = calibrator
        self.config = dict(config)

        if self.config.get("score_transform") != "clipped_logit":
            raise ValueError("Unsupported calibration score transform.")

        self.positive_class = int(self.config["positive_class"])
        if self.positive_class != 1:
            raise ValueError("DEADLINK expects class 1 to represent phishing.")

        if set(model.classes_) != {0, 1} or set(calibrator.classes_) != {0, 1}:
            raise ValueError("Both saved estimators must use binary classes 0 and 1.")

        self.epsilon = float(self.config["clip_epsilon"])
        self.warning = float(self.config["warning_threshold"])
        high = self.config.get("high_risk_threshold")
        self.high = None if high is None else float(high)

        if not 0 < self.epsilon < 0.5:
            raise ValueError("Invalid clipping epsilon.")
        if not 0 <= self.warning <= 1:
            raise ValueError("Invalid warning threshold.")
        if self.high is not None and not self.warning < self.high <= 1:
            raise ValueError("High-risk threshold must exceed the warning threshold.")

    @classmethod
    def from_directory(cls, model_dir: Path | str = DEFAULT_MODEL_DIR):
        """Load the student's own trusted, locally trained joblib artifacts."""
        model_dir = Path(model_dir)
        config = json.loads((model_dir / "url_risk_thresholds.json").read_text(encoding="utf-8"))

        def local_artifact(name):
            filename = config[name]
            if not isinstance(filename, str) or Path(filename).name != filename:
                raise ValueError(f"Invalid local artifact name: {name}")
            return model_dir / filename

        model = joblib.load(local_artifact("model_file"))
        calibrator = joblib.load(local_artifact("calibrator_file"))
        return cls(model, calibrator, config)

    def predict_batch(self, urls: Iterable[str]) -> list[dict]:
        """Score URLs without fetching them; validate the entire input batch."""
        if isinstance(urls, str):
            raise TypeError("Pass a sequence of URL strings, not a single string.")

        checked = [validate_url(url) for url in urls]
        if not checked:
            return []

        raw_scores = _positive_scores(self.model, checked, self.positive_class)
        p = np.clip(raw_scores, self.epsilon, 1.0 - self.epsilon)
        logits = np.log(p / (1.0 - p)).reshape(-1, 1)
        calibrated_scores = _positive_scores(self.calibrator, logits, self.positive_class)

        if len(raw_scores) != len(checked) or len(calibrated_scores) != len(checked):
            raise ValueError("Model returned an unexpected number of scores.")

        return [
            {
                "raw_score": float(raw),
                "calibrated_score": float(calibrated),
                "risk_level": risk_tier(float(calibrated), self.warning, self.high),
                "source": "url_only",
                "warning_threshold": self.warning,
                "high_risk_threshold": self.high,
                "note": "URL-only risk estimate; low risk does not establish safety."
            }
            for raw, calibrated in zip(raw_scores, calibrated_scores)
        ]

    def predict(self, url: str) -> dict:
        return self.predict_batch([url])[0]


@lru_cache(maxsize=1)
def get_url_detector() -> URLDetector:
    """Load the saved detector once per Python process."""
    return URLDetector.from_directory()


def analyze_url(url: str) -> dict:
    return get_url_detector().predict(url)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run offline DEADLINK URL risk scoring.")
    parser.add_argument("url", help="An absolute HTTP(S) URL")
    args = parser.parse_args()
    try:
        print(json.dumps(analyze_url(args.url), indent=2))
    except (ValueError, FileNotFoundError) as exc:
        parser.exit(1, f"URL detection failed: {exc}\n")

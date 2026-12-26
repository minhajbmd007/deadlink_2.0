"""Offline, experimental text evidence for DEADLINK 2.0.

Uses the original frozen Notebook 11 pipeline and its exact subject/body
normalization. Not a calibrated probability, verdict or blocking policy.
Never fetches links, reads mail accounts or logs message content.
"""
import argparse
import hashlib
import html
import json
import re
import unicodedata
from pathlib import Path

import joblib
import numpy as np
import sklearn

ROOT = Path(__file__).resolve().parents[2]
MAX_TEXT_LENGTH = 100_000
MODEL_FILE = "text_phishing_development_pipeline.joblib"
URL_RE = re.compile(r"""(?i)(?:https?://|hxxps?://|www\.)[^\s<>\[\]"']+""")
EMAIL_RE = re.compile(r"(?i)\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
BLOCK_RE = re.compile(r"(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)\s*>")
TAG_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9:-]*(?:\s+[^<>]*)?\s*/?>")
SPACE_RE = re.compile(r"\s+")
MASK_RE = re.compile(r"(?i)\[(?:URL|EMAIL_ADDRESS)\]")


def clean(value: str | None) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError("Expected subject/body strings or None.")
    x = unicodedata.normalize("NFKC", html.unescape(value))
    x = BLOCK_RE.sub(" ", x)
    x = TAG_RE.sub(" ", x)
    x = URL_RE.sub(" ", x)
    x = EMAIL_RE.sub(" ", x)
    x = MASK_RE.sub(" ", x)
    return SPACE_RE.sub(" ", x).strip()


def prepare_text(subject: str | None = "", body: str | None = "") -> str:
    for value in (subject, body):
        if value is not None and not isinstance(value, str):
            raise TypeError("Expected subject/body strings or None.")
    if len(subject or "") + len(body or "") > MAX_TEXT_LENGTH:
        raise ValueError(f"Message exceeds {MAX_TEXT_LENGTH} characters; not scored.")
    return (clean(subject) + "\n" + clean(body)).strip()


def sha256_file(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


class TextDetector:
    """Return raw research evidence, without risk tiers or decision authority."""

    def __init__(self, model, *, model_sha256: str | None = None):
        classes = list(model.classes_)
        if len(classes) != 2 or set(classes) != {0, 1}:
            raise ValueError("Expected benign=0 and phishing=1.")
        self._model = model
        self._positive_index = classes.index(1)
        self._model_sha256 = model_sha256

    @classmethod
    def from_project(cls, root: Path | str = ROOT):
        """Load only locally produced, trusted artifacts. Hashes check consistency,
        not authenticity. joblib files must never come from untrusted sources.
        """
        root = Path(root)
        reports = root / "reports"
        model_path = root / "models" / MODEL_FILE
        training = json.loads((reports / "text_model_training_manifest.json").read_text(encoding="utf-8"))
        diagnostic = json.loads((reports / "text_v4_diagnostic_manifest.json").read_text(encoding="utf-8"))
        if training.get("model_file") != MODEL_FILE:
            raise ValueError("Unexpected reference model in Notebook 11 manifest.")
        if training.get("label_mapping") != {"phishing": 1, "valid": 0, "spam": 0}:
            raise ValueError("Unexpected training label mapping.")
        if training.get("sklearn_version") != sklearn.__version__:
            raise ValueError("Run in the same scikit-learn version used for training.")
        if (diagnostic.get("risk_policy_enabled") is not False
                or diagnostic.get("model_or_threshold_refitted") is not False):
            raise ValueError("Unexpected diagnostic policy state; review Notebook 15.")
        digest = sha256_file(model_path)
        if digest != training.get("model_sha256") or digest != diagnostic.get("original_model_sha256"):
            raise ValueError("Reference model checksum mismatch. Do not overwrite the frozen model.")
        return cls(joblib.load(model_path), model_sha256=digest)

    def predict(self, *, subject: str | None = "", body: str | None = "") -> dict:
        text = prepare_text(subject, body)
        score = None
        status = "NO_USABLE_TEXT"
        if text:
            probs = np.asarray(self._model.predict_proba([text]), dtype=float)
            if probs.shape != (1, 2) or not np.isfinite(probs).all() or np.any((probs < 0) | (probs > 1)):
                raise ValueError("Model returned invalid scores.")
            if not np.allclose(probs.sum(axis=1), 1.0):
                raise ValueError("Model returned invalid class probabilities.")
            score = float(probs[0, self._positive_index])
            status = "EXPERIMENTAL_EVIDENCE"
        return {
            "source": "text_only",
            "model": "original_frozen",
            "model_sha256": self._model_sha256,
            "status": status,
            "raw_score": score,
            "calibrated": False,
            "decision_authority": False,
            "note": "Research-only raw score; not a phishing verdict or proof of safety.",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subject", default="")
    parser.add_argument("--body", default="")
    args = parser.parse_args()
    result = TextDetector.from_project().predict(subject=args.subject, body=args.body)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()

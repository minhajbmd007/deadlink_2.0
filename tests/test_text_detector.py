"""Offline tests. These verify the interface, not phishing accuracy."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from src.detectors.text_detector import (
    TextDetector, prepare_text, sha256_file, MODEL_FILE, MAX_TEXT_LENGTH,
)


class FakeModel:
    classes_ = np.array([1, 0])

    def __init__(self):
        self.seen = []

    def predict_proba(self, texts):
        self.seen.extend(texts)
        return np.array([[0.8, 0.2]])


class TextDetectorTests(unittest.TestCase):
    def test_preserves_newline(self):
        self.assertEqual(prepare_text("  Academic   meeting ", " Room 12 "), "Academic meeting\nRoom 12")

    def test_training_style_normalization(self):
        self.assertEqual(prepare_text("Ａ &amp; B", "<style>hidden</style><b>Report</b> https://example.com user@example.com [URL] [EMAIL_ADDRESS]"), "A & B\nReport")

    def test_no_usable_text(self):
        model = FakeModel()
        result = TextDetector(model).predict(body="https://example.com [EMAIL_ADDRESS]")
        self.assertIsNone(result["raw_score"])
        self.assertEqual(result["status"], "NO_USABLE_TEXT")
        self.assertFalse(result["decision_authority"])
        self.assertEqual(model.seen, [])

    def test_empty_none(self):
        self.assertIsNone(TextDetector(FakeModel()).predict(subject=None, body=None)["raw_score"])

    def test_positive_class_order(self):
        model = FakeModel()
        output = TextDetector(model).predict(subject="Test", body="Report")
        self.assertEqual(output["raw_score"], 0.8)
        self.assertEqual(model.seen, ["Test\nReport"])
        self.assertFalse(output["calibrated"])

    def test_no_verdict(self):
        output = TextDetector(FakeModel()).predict(body="Report")
        self.assertFalse(output["decision_authority"])
        for key in ("risk_level", "prediction", "calibrated_score", "warning_threshold"):
            self.assertNotIn(key, output)
        self.assertNotIn("Report", json.dumps(output))

    def test_invalid_types(self):
        for value in (123, [], {}, b"text"):
            with self.subTest(value=value), self.assertRaises(TypeError):
                prepare_text(body=value)

    def test_oversized(self):
        with self.assertRaises(ValueError):
            prepare_text(body="x" * (MAX_TEXT_LENGTH + 1))

    def test_invalid_classes(self):
        model = FakeModel()
        model.classes_ = [1, 2]
        with self.assertRaises(ValueError):
            TextDetector(model)

    def test_invalid_scores(self):
        model = FakeModel()
        for probs in ([[np.nan, 0]], [[1.2, -0.2]], [[0.8, 0.8]], [[0.8]]):
            with self.subTest(probs=probs), patch.object(model, "predict_proba", return_value=probs):
                with self.assertRaises(ValueError):
                    TextDetector(model).predict(body="Message")

    def test_trusted_artifact_loading_and_tampering(self):
        # Tiny synthetic estimator only for verifying serialization/integration.
        model = make_pipeline(TfidfVectorizer(), LogisticRegression()).fit(
            ["academic meeting", "weekly report", "account warning", "credential request"], [0, 0, 1, 1]
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "models").mkdir()
            (root / "reports").mkdir()
            path = root / "models" / MODEL_FILE
            joblib.dump(model, path)
            digest = sha256_file(path)
            training = {"model_file": MODEL_FILE, "model_sha256": digest,
                        "sklearn_version": sklearn.__version__,
                        "label_mapping": {"phishing": 1, "valid": 0, "spam": 0}}
            diagnostic = {"original_model_sha256": digest, "risk_policy_enabled": False,
                          "model_or_threshold_refitted": False}
            (root / "reports" / "text_model_training_manifest.json").write_text(json.dumps(training))
            (root / "reports" / "text_v4_diagnostic_manifest.json").write_text(json.dumps(diagnostic))
            loaded = TextDetector.from_project(root)
            expected = model.predict_proba(["weekly report"])[0, 1]
            self.assertAlmostEqual(loaded.predict(body="weekly report")["raw_score"], expected)
            with path.open("ab") as handle:
                handle.write(b"tampered")
            with patch("src.detectors.text_detector.joblib.load") as loader:
                with self.assertRaises(ValueError):
                    TextDetector.from_project(root)
                loader.assert_not_called()


if __name__ == "__main__":
    unittest.main()

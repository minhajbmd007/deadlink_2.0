import json
import tempfile
import unittest
import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from src.detectors.text_detector import sha256_file, MODEL_FILE
from pathlib import Path

from src.fusion.risk_fusion import RiskFusionEngine, MAX_URLS
from src.detectors.url_detector import risk_tier
from src.intelligence.reputation import ReputationSnapshot


class FakeURL:
    warning = .65
    high = .8

    def __init__(self):
        self.calls = []

    def predict(self, url):
        self.calls.append(url)
        if "/fail" in url:
            raise RuntimeError("fixture failure")
        score = .9 if "/high" in url else .7 if "/warn" in url else .2
        return {"raw_score": score, "calibrated_score": score,
                "risk_level": risk_tier(score, self.warning, self.high),
                "warning_threshold": self.warning, "high_risk_threshold": self.high}


class FakeText:
    def predict(self, *, subject, body):
        return {"status": "EXPERIMENTAL_EVIDENCE", "raw_score": .99,
                "model": "original_frozen", "model_sha256": "fixture",
                "calibrated": False, "decision_authority": False}


LOW = "https://test.example/low"
WARN = "https://test.example/warn"
HIGH = "https://test.example/high"
FAIL = "https://test.example/fail"


class FusionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        file = Path(self.temp.name) / "fixture.txt"
        file.write_text(LOW + "\n")
        self.rep = ReputationSnapshot.from_file(file)
        self.url = FakeURL()
        self.engine = RiskFusionEngine(self.url, FakeText(), self.rep)

    def test_url_policy_frozen_despite_advisories(self):
        report = self.engine.assess(urls=[LOW], body="Example")
        self.assertEqual(report["highest_scored_url_tier"], "LOW_RISK")
        self.assertEqual(report["url_policy_status"], "NO_URL_WARNING")
        self.assertTrue(report["url_evidence"][0]["reputation"]["match"])
        self.assertEqual(report["text_evidence"]["raw_score"], .99)
        self.assertEqual(len(report["reputation_advisories"]), 1)
        self.assertIsNone(report["fused_probability"])
        self.assertIsNone(report["message_verdict"])
        self.assertFalse(report["automatic_blocking"])

    def test_highest_url_tier(self):
        report = self.engine.assess(urls=[LOW, WARN, HIGH])
        self.assertEqual(report["highest_scored_url_tier"], "HIGH_RISK")
        self.assertEqual(report["url_policy_status"], "URL_WARNING_PRESENT")

    def test_partial_invalid_with_warning(self):
        report = self.engine.assess(urls=["invalid", WARN])
        self.assertEqual(report["url_policy_status"], "URL_WARNING_PRESENT")
        self.assertFalse(report["url_coverage"]["complete"])
        self.assertEqual(report["url_coverage"]["invalid"], 1)

    def test_partial_low_not_no_warning(self):
        report = self.engine.assess(urls=[LOW, "invalid", FAIL])
        self.assertEqual(report["url_policy_status"], "INCOMPLETE_URL_EVIDENCE")
        self.assertEqual(report["url_coverage"]["inference_failed"], 1)

    def test_all_unavailable(self):
        report = self.engine.assess(urls=[FAIL, "invalid"])
        self.assertEqual(report["url_policy_status"], "NO_URL_SCORE_AVAILABLE")
        self.assertIsNone(report["highest_scored_url_tier"])

    def test_text_only(self):
        report = self.engine.assess(body="Text only")
        self.assertEqual(report["url_policy_status"], "NO_URLS_PROVIDED")
        self.assertIsNone(report["highest_scored_url_tier"])
        self.assertEqual(report["text_evidence"]["status"], "EXPERIMENTAL_EVIDENCE")

    def test_empty_not_safe(self):
        report = self.engine.assess()
        self.assertEqual(report["url_policy_status"], "NO_URLS_PROVIDED")
        self.assertFalse(report["url_coverage"]["complete"])
        self.assertEqual(report["text_evidence"]["status"], "NOT_PROVIDED")

    def test_exact_deduplication(self):
        report = self.engine.assess(urls=[LOW, " " + LOW + " "])
        self.assertEqual(self.url.calls, [LOW])
        self.assertEqual(report["url_coverage"]["unique_valid"], 1)
        self.assertEqual(report["url_evidence"][1]["duplicate_of"], 0)
        self.assertEqual(len(report["reputation_advisories"]), 1)

    def test_missing_auxiliaries(self):
        report = RiskFusionEngine(self.url).assess(urls=[HIGH], subject="Test")
        self.assertEqual(report["highest_scored_url_tier"], "HIGH_RISK")
        self.assertEqual(report["url_evidence"][0]["reputation"]["status"], "UNAVAILABLE")
        self.assertEqual(report["text_evidence"]["status"], "UNAVAILABLE")

    def test_inconsistent_url_tier(self):
        class BadURL(FakeURL):
            def predict(self, url):
                result = super().predict(url)
                result["risk_level"] = "LOW_RISK"
                return result
        report = RiskFusionEngine(BadURL()).assess(urls=[HIGH])
        self.assertEqual(report["url_policy_status"], "NO_URL_SCORE_AVAILABLE")

    def test_invalid_batch_and_types(self):
        with self.assertRaises(TypeError):
            self.engine.assess(urls=LOW)
        with self.assertRaises(ValueError):
            self.engine.assess(urls=[LOW] * (MAX_URLS + 1))
        with self.assertRaises(TypeError):
            self.engine.assess(body=123)

    def test_privacy(self):
        output = json.dumps(self.engine.assess(urls=[LOW], body="private message"), allow_nan=False)
        self.assertNotIn(LOW, output)
        self.assertNotIn("private message", output)

    def test_feed_failure_does_not_discard_url(self):
        class BadFeed:
            def lookup(self, url):
                raise RuntimeError("unavailable")
        report = RiskFusionEngine(self.url, FakeText(), BadFeed()).assess(urls=[WARN])
        self.assertEqual(report["url_policy_status"], "URL_WARNING_PRESENT")
        self.assertEqual(report["url_evidence"][0]["reputation"]["status"], "UNAVAILABLE")

    def test_high_risk_disabled(self):
        class NoHigh(FakeURL):
            high = None
        report = RiskFusionEngine(NoHigh()).assess(urls=[HIGH])
        self.assertEqual(report["highest_scored_url_tier"], "SUSPICIOUS")

    def test_text_failure_does_not_discard_url(self):
        class BadText:
            def predict(self, **kwargs):
                raise ValueError("unavailable")
        report = RiskFusionEngine(self.url, BadText()).assess(urls=[HIGH], body="Example")
        self.assertEqual(report["text_evidence"]["status"], "UNAVAILABLE")
        self.assertEqual(report["url_policy_status"], "URL_WARNING_PRESENT")


    def test_trusted_local_artifact_integration(self):
        # Tiny fixture estimators exercise actual serialization and all three
        # module interfaces, not real phishing performance.
        root = Path(self.temp.name)
        models = root / "models"
        reports = root / "reports"
        external = root / "data" / "external"
        for folder in (models, reports, external):
            folder.mkdir(parents=True)
        pipeline = make_pipeline(TfidfVectorizer(analyzer="char", ngram_range=(2,3)),
                                 LogisticRegression()).fit(
            [LOW, "https://safe.example/meeting", WARN, HIGH], [0,0,1,1])
        calibrator = LogisticRegression().fit(np.array([[-2],[-1],[1],[2]]), [0,0,1,1])
        joblib.dump(pipeline, models / "url_robust_pipeline.joblib")
        joblib.dump(calibrator, models / "url_score_calibrator.joblib")
        config = {"model_file": "url_robust_pipeline.joblib",
                  "calibrator_file": "url_score_calibrator.joblib",
                  "score_transform": "clipped_logit", "clip_epsilon": 1e-6,
                  "positive_class": 1, "warning_threshold": .65, "high_risk_threshold": .8}
        (models / "url_risk_thresholds.json").write_text(json.dumps(config))
        old = {"warning_threshold": .65, "high_risk_threshold": .8}
        (reports / "url_heldout_manifest.json").write_text(json.dumps(old))
        text = make_pipeline(TfidfVectorizer(), LogisticRegression()).fit(
            ["project meeting","weekly report","account login","credential request"], [0,0,1,1])
        joblib.dump(text, models / MODEL_FILE)
        digest = sha256_file(models / MODEL_FILE)
        training = {"model_file": MODEL_FILE, "model_sha256": digest,
                    "sklearn_version": sklearn.__version__,
                    "label_mapping": {"phishing": 1, "valid": 0, "spam": 0}}
        diagnostic = {"original_model_sha256": digest, "risk_policy_enabled": False,
                      "model_or_threshold_refitted": False}
        (reports / "text_model_training_manifest.json").write_text(json.dumps(training))
        (reports / "text_v4_diagnostic_manifest.json").write_text(json.dumps(diagnostic))
        (external / "openphish_feed.txt").write_text(LOW + "\n")
        loaded = RiskFusionEngine.from_project(root, include_reputation=True)
        result = loaded.assess(urls=[LOW], body="weekly report")
        direct = loaded.url_detector.predict(LOW)
        self.assertEqual(result["highest_scored_url_tier"], direct["risk_level"])
        self.assertEqual(result["url_evidence"][0]["url_model"]["calibrated_score"], direct["calibrated_score"])
        self.assertEqual(result["text_evidence"]["status"], "EXPERIMENTAL_EVIDENCE")
        self.assertTrue(result["url_evidence"][0]["reputation"]["match"])
        self.assertEqual(len(result["url_artifact_sha256"]), 3)
        old["warning_threshold"] = .5
        (reports / "url_heldout_manifest.json").write_text(json.dumps(old))
        with self.assertRaises(ValueError):
            RiskFusionEngine.from_project(root)


if __name__ == "__main__":
    unittest.main()

import json
import os
from datetime import timedelta
from pathlib import Path
import tempfile
import unittest

from src.intelligence.reputation import ReputationSnapshot, validate_indicator, utc_now


class ReputationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "feed.txt"
        self.url = "https://test.example/marker?x=1"
        self.path.write_text(self.url + "\n" + self.url + "\n\nnot-a-url\n", encoding="utf-8")

    def test_audit_counts(self):
        stats = ReputationSnapshot.from_file(self.path).summary()
        self.assertEqual(stats["unique_indicators"], 1)
        self.assertEqual(stats["duplicate_lines"], 1)
        self.assertEqual(stats["rejected_lines"], 1)
        self.assertEqual(stats["blank_lines"], 1)
        self.assertEqual(stats["line_count"], 4)

    def test_exact_match(self):
        snapshot = ReputationSnapshot.from_file(self.path)
        self.assertTrue(snapshot.lookup(self.url)["match"])
        self.assertTrue(snapshot.lookup(" " + self.url + " ")["match"])

    def test_different_path_query_domain_scheme(self):
        snapshot = ReputationSnapshot.from_file(self.path)
        for url in ("https://test.example/other?x=1", "https://test.example/marker?x=2",
                    "https://test.example.other.invalid/marker?x=1", "http://test.example/marker?x=1",
                    "https://TEST.example/marker?x=1", self.url + "#other"):
            with self.subTest(url=url):
                self.assertFalse(snapshot.lookup(url)["match"])

    def test_absence_not_safety(self):
        response = ReputationSnapshot.from_file(self.path).lookup("https://example.invalid/")
        self.assertEqual(response["status"], "NOT_LISTED")
        self.assertFalse(response["decision_authority"])

    def test_stale_match_preserved_but_flagged(self):
        past = (utc_now() - timedelta(hours=30)).timestamp()
        os.utime(self.path, (past, past))
        response = ReputationSnapshot.from_file(self.path).lookup(self.url)
        self.assertTrue(response["match"])
        self.assertEqual(response["freshness"], "STALE_LOCAL_FILE")
        self.assertFalse(response["decision_authority"])

    def test_future_timestamp(self):
        future = (utc_now() + timedelta(hours=1)).timestamp()
        os.utime(self.path, (future, future))
        self.assertEqual(ReputationSnapshot.from_file(self.path).summary()["freshness"], "CLOCK_UNCERTAIN")

    def test_invalid_input(self):
        for url in ("", "ftp://test.example/", "https://", "https://test.example:99999/",
                    "https://test .example/", "https://test.example/\\abc", "https://."):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_indicator(url)
        with self.assertRaises(TypeError):
            validate_indicator(None)

    def test_missing_file(self):
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            ReputationSnapshot.from_file(self.path)

    def test_empty_or_invalid_file(self):
        for raw in (b"", b"<html>Error</html>", b"\xff"):
            self.path.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                ReputationSnapshot.from_file(self.path)

    def test_source_no_raw_indicator_disclosure(self):
        snapshot = ReputationSnapshot.from_file(self.path)
        self.assertNotIn(self.url, json.dumps(snapshot.summary()))
        self.assertNotIn(self.url, repr(snapshot))
        self.assertNotIn(self.url, json.dumps(snapshot.lookup(self.url)))

    def test_self_check(self):
        result = ReputationSnapshot.from_file(self.path).self_check()
        self.assertTrue(result["listed_control_found"])
        self.assertFalse(result["absent_control_found"])

    def test_snapshot_does_not_change_when_file_changes(self):
        snapshot = ReputationSnapshot.from_file(self.path)
        self.path.write_text("https://different.example/marker\n")
        self.assertTrue(snapshot.lookup(self.url)["match"])
        self.assertNotEqual(snapshot.sha256, ReputationSnapshot.from_file(self.path).sha256)


if __name__ == "__main__":
    unittest.main()

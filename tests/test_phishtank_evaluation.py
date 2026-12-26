import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from urllib.parse import urlsplit

import pandas as pd

from src.evaluation.phishtank_evaluation import (
    COLUMNS, day_window, load_snapshot, select_recent, prior_report, score_unique,
    summarize_positive,
)
from src.evaluation.url_evaluation import REPO, sha_file


def validate(url):
    if not isinstance(url,str) or not url.startswith("https://") or not urlsplit(url).hostname:
        raise ValueError("Invalid URL")
    return url.strip()


def extractor(host):
    parts=host.split(".")
    return SimpleNamespace(domain=parts[-2],suffix=parts[-1])


def row(url,submitted="2026-12-20T00:00:00+00:00",verified_at="2026-12-21T00:00:00+00:00",
        verified="yes",online="yes"):
    return dict(url=url,submission_time=submitted,verified=verified,verification_time=verified_at,online=online)


class PhishTankEvaluationTests(unittest.TestCase):
    def test_window(self):
        a,b=day_window("2026-12-26")
        self.assertEqual(a.isoformat(),"2026-11-26T18:30:00+00:00")
        self.assertEqual(b.isoformat(),"2026-12-26T18:30:00+00:00")
        with self.assertRaises(ValueError):
            day_window("2026-12-99")

    def test_load_snapshot(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"feed.csv"
            pd.DataFrame([row("https://one.example/")]).to_csv(p,index=False)
            d,h=load_snapshot(p)
            self.assertEqual(set(d.columns),set(COLUMNS))
            self.assertEqual(h,sha_file(p))
            p.write_text("<html>not a CSV</html>")
            with self.assertRaises(ValueError):
                load_snapshot(p)

    def test_screening_and_overlap(self):
        d=pd.DataFrame([
            row("https://one.example/a"),row("https://one.example/a"),
            row("https://sub.old.example/a"),
            row("https://offline.example/",online="no"),
            row("https://pending.example/",verified="no"),
            row("https://badtime.example/",submitted="2026-12-25T00:00:00"),
            row("https://backwards.example/",submitted="2026-12-22T00:00:00Z"),
            row("https://oldtime.example/",submitted="2026-11-01T00:00:00Z"),
            row("https://future.example/",verified_at="2026-12-28T00:00:00Z"),
            row("invalid"),
        ])
        a,b,stats=select_recent(d,"2026-12-26",{"old.example"},validate,extractor)
        self.assertEqual(len(a),2)
        self.assertEqual(len(b),1)
        self.assertEqual(stats["duplicate_rows"],1)
        self.assertEqual(stats["invalid_dates_or_order"],2)
        self.assertEqual(stats["outside_recent_window"],2)
        self.assertEqual(stats["not_verified_or_online"],2)
        self.assertEqual(stats["invalid_url"],1)
        self.assertEqual(stats["overlaps_recorded_prior_domains"],1)
        _,_,other=select_recent(d,"2026-12-26",{"old.example"},validate,extractor)
        self.assertEqual(stats["new_domain_sample"]["sample_sha256"],other["new_domain_sample"]["sample_sha256"])

    def test_empty_novel_is_explicit(self):
        d=pd.DataFrame([row("https://one.example/")])
        a,b,stats=select_recent(d,"2026-12-26",{"one.example"},validate,extractor)
        self.assertEqual(len(a),1)
        self.assertTrue(b.empty)
        self.assertEqual(stats["new_domain_sample"]["n"],0)

    def test_no_recent(self):
        d=pd.DataFrame([row("https://one.example/",online="no")])
        with self.assertRaises(ValueError):
            select_recent(d,"2026-12-26",set(),validate,extractor)

    def test_prior_report(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            p=root/"reports"; p.mkdir()
            rev="a"*40
            old={"repository":REPO,"revision":rev,"selected_official_test_files":["data/test-0.parquet"],
                 "reserved_other_test_files":["data/test-1.parquet"]}
            oldpath=p/"url_heldout_manifest.json"; oldpath.write_text(json.dumps(old))
            prior={"repository":REPO,"revision":rev,"selected_files":["data/test-1.parquet"],
                   "prior_manifest_sha256":sha_file(oldpath),"url_artifact_sha256":{"test":"hash"},
                   "recorded_split_audit":{},"screening":{"sample_sha256":"abc"}}
            (p/"phase11_url_evaluation_1.json").write_text(json.dumps(prior))
            result,files=prior_report(root,rev,old,{"test":"hash"},{})
            self.assertEqual(result,prior)
            self.assertEqual(len(files),1)
            prior["screening"]["sample_sha256"]="other"
            (p/"phase11_url_evaluation_2.json").write_text(json.dumps(prior))
            with self.assertRaises(ValueError):
                prior_report(root,rev,old,{"test":"hash"},{})

    def test_score_once_and_failures(self):
        class Detector:
            def predict_batch(self,urls):
                if "bad" in urls:
                    raise ValueError("bad")
                return [{"raw_score":.4,"calibrated_score":.8} for _ in urls]
        s=score_unique(["ok","bad","ok"],Detector())
        self.assertEqual(set(s),{"ok","bad"})
        self.assertEqual(s["bad"],(None,None))
        self.assertEqual(s["ok"],(.4,.8))

    def test_positive_metrics(self):
        d=pd.DataFrame({"url":["a","b","c"],"domain_group":["domain1","domain1","domain2"]})
        s={"a":(.4,.8),"b":(.2,.3),"c":(None,None)}
        r=summarize_positive(d,s,.5,calibrated=True,cohort="test",policy="test")
        self.assertEqual(r["submitted"],3)
        self.assertEqual(r["scored"],2)
        self.assertEqual(r["flagged"],1)
        self.assertEqual(r["inference_failed"],1)
        self.assertEqual(r["recall_scored"],.5)
        self.assertAlmostEqual(r["recall_all_failures_counted_as_missed"],1/3)
        self.assertAlmostEqual(r["domain_macro_recall_all"],.25)
        self.assertNotIn("fpr",r)
        json.dumps(r,allow_nan=False)


if __name__ == "__main__":
    unittest.main()

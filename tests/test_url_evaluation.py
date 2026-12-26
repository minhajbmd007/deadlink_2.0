import unittest
from types import SimpleNamespace
from tempfile import TemporaryDirectory
from pathlib import Path
from urllib.parse import urlsplit
import json
import numpy as np
import pandas as pd

from src.evaluation.url_evaluation import (
    REPO, REQUIRED_SPLITS, select_shards, screen, score_batches,
    metric_row, known_domains, save_report, feed_audit,
)


def validate(url):
    if not isinstance(url,str) or not url.startswith("https://") or not urlsplit(url).hostname:
        raise ValueError("bad")
    return url.strip()


def extractor(host):
    parts=host.split(".")
    return SimpleNamespace(domain=parts[-2],suffix=parts[-1])


class EvaluationTests(unittest.TestCase):
    def test_shards(self):
        rev="a"*40
        files=[f"data/test-{i}.parquet" for i in range(10)]
        prior={"repository":REPO,"revision":rev,"selected_official_test_files":files[:4],
               "reserved_other_test_files":files[4:]}
        selected,reserved=select_shards(files,prior,rev)
        self.assertEqual(len(selected),4)
        self.assertFalse(set(selected)&set(files[:4]))
        self.assertEqual(set(selected)|set(reserved),set(files[4:]))
        with self.assertRaises(ValueError):
            select_shards(files[:-1],prior,rev)

    def test_shards_exhausted(self):
        rev="a"*40
        files=["data/test-0.parquet"]
        prior={"repository":REPO,"revision":rev,"selected_official_test_files":files,
               "reserved_other_test_files":[]}
        with self.assertRaises(ValueError):
            select_shards(files,prior,rev)

    def test_missing_split(self):
        with TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                known_domains(tmp)

    def test_all_splits(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            p=root/"data/processed"
            p.mkdir(parents=True)
            for i,name in enumerate(REQUIRED_SPLITS):
                (p/(name+".csv")).write_text(f"domain_group\ndomain{i}.example\n")
            known,counts=known_domains(root)
            self.assertEqual(len(known),len(REQUIRED_SPLITS))
            self.assertTrue(all(len(v["sha256"])==64 for v in counts.values()))

    def test_screen(self):
        urls=[
            ("https://one.example/a","benign"),("https://one.example/a","benign"),
            ("https://two.example/a","phish"),("https://two.example/b","phish"),
            ("https://prior.example/a","benign"),("https://sub.prior.example/b","phish"),
            ("https://conflict.example/a","benign"),("https://conflict.example/a","phish"),
            ("bad","phish"),("https://unknown.example/a","unknown"),
        ]
        raw=pd.DataFrame(urls,columns=["url","label"]).assign(date="2025-01-01")
        s,a=screen(raw,{"prior.example"},validate,extractor,cap=1)
        self.assertEqual(len(s),2)
        self.assertEqual(a["invalid_url"],1)
        self.assertEqual(a["duplicate_rows"],1)
        self.assertEqual(a["conflicting_rows"],2)
        self.assertEqual(a["recorded_domain_overlap"],2)
        self.assertEqual(a["invalid_label"],1)
        self.assertEqual(a["sampling_excluded"],1)
        self.assertEqual(a["input_rows"],10)
        self.assertEqual(set(s.is_phishing),{0,1})
        _,b=screen(raw,{"prior.example"},validate,extractor,cap=1)
        self.assertEqual(a["sample_sha256"],b["sample_sha256"])

    def test_screen_single_class(self):
        raw=pd.DataFrame({"url":["https://one.example/"],"label":["benign"],"date":["2025-01-01"]})
        with self.assertRaises(ValueError):
            screen(raw,set(),validate,extractor)

    def test_score_batches_retry(self):
        class Detector:
            def predict_batch(self, urls):
                if "fail" in urls:
                    raise ValueError("bad")
                return [{"raw_score":.4,"calibrated_score":.6} for x in urls]
        class Original:
            classes_=[1,0]
            def predict_proba(self, urls):
                return np.array([[.3,.7] for x in urls])
        r,c,b=score_batches(["ok","fail","ok"],Detector(),Original())
        self.assertTrue(np.isnan(r[1]) and np.isnan(c[1]))
        np.testing.assert_allclose(r[[0,2]],[.4,.4])
        np.testing.assert_allclose(b,[.3,.3,.3])

    def test_metrics(self):
        r=metric_row("frozen",[0,0,1,1],[.1,.8,.3,.9],.5,["a","b","c","d"])
        self.assertEqual([r[k] for k in ("tn","fp","fn","tp")],[1,1,1,1])
        self.assertEqual(r["recall"],.5)
        self.assertEqual(r["fpr"],.5)
        self.assertEqual(r["balanced_accuracy"],.5)
        self.assertEqual(r["domain_macro_balanced_accuracy"],.5)
        json.dumps(r,allow_nan=False)

    def test_feed_audit_no_raw(self):
        class Snapshot:
            def lookup(self,url,**kw):
                return {"match":url=="fixture-listed"}
            def summary(self,**kw):
                return {"freshness":"RECENT_LOCAL_FILE"}
        r=feed_audit(Snapshot(),["fixture-listed","fixture-absent"],[1,0],[.2,.9],.5)
        self.assertEqual(r["by_label"][1]["listed_and_ml_no_warning"],1)
        self.assertNotIn("fixture-listed",json.dumps(r))

    def test_save_report(self):
        with TemporaryDirectory() as tmp:
            p=save_report(tmp,"test",{"n":3})
            self.assertEqual(json.loads(p.read_text()),{"n":3})


if __name__=="__main__":
    unittest.main()

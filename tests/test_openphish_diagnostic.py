import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from urllib.parse import urlsplit
import json
import pandas as pd

from src.evaluation.openphish_diagnostic import prepare_snapshot, agreement_row, diagnose

def validate(url):
    if not isinstance(url,str) or not url.startswith("https://") or not urlsplit(url).hostname:
        raise ValueError("Invalid")
    return url.strip()

def extractor(host):
    bits=host.split(".")
    return SimpleNamespace(domain=bits[-2],suffix=bits[-1])

class Detector:
    warning=.6
    high=.8
    def predict_batch(self,urls):
        if any("/fail" in u for u in urls):
            raise ValueError("Fixture failure")
        return [{"raw_score":.9 if "/warn" in u else .2,
                 "calibrated_score":.9 if "/warn" in u else .3} for u in urls]

class Tests(unittest.TestCase):
    def test_prepare_and_accounting(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"feed.txt"
            p.write_text("https://one.example/warn\nhttps://sub.old.example/low\nhttps://one.example/warn\ninvalid\nhttp://only-http.example/\n\n")
            a,b,r=prepare_snapshot(p,{"old.example"},validate,extractor)
            self.assertEqual(r["snapshot"]["line_count"],6)
            self.assertEqual(r["snapshot"]["unique_indicators"],3)
            self.assertEqual(r["url_detector_invalid"],1)
            self.assertEqual(len(a),2)
            self.assertEqual(len(b),1)
            self.assertEqual(r["eligible_recorded_domain_rows"],1)
            self.assertNotIn("one.example",json.dumps(r))
            _,_,other=prepare_snapshot(p,{"old.example"},validate,extractor)
            self.assertEqual(r["all_feed_sample"]["sample_sha256"],other["all_feed_sample"]["sample_sha256"])

    def test_empty_outside(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"feed.txt";p.write_text("https://old.example/\n")
            a,b,r=prepare_snapshot(p,{"old.example"},validate,extractor)
            self.assertTrue(b.empty)
            self.assertEqual(len(a),1)

    def test_cap(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"feed.txt";p.write_text("https://one.example/a\nhttps://two.example/b\n")
            a,b,r=prepare_snapshot(p,set(),validate,extractor,cap=1)
            self.assertEqual(len(a),1)
            self.assertEqual(len(b),1)
            self.assertEqual(r["eligible_indicators"],2)

    def test_agreement_with_failure(self):
        d=pd.DataFrame({"url":["a","b","c"],"domain_group":["one","two","two"]})
        scores={"a":(.7,.9),"b":(.2,.3),"c":(None,None)}
        row=agreement_row(d,scores,.6,True,"fixture","warning")
        self.assertEqual(row["flagged_by_ml"],1)
        self.assertEqual(row["below_threshold_scored"],1)
        self.assertEqual(row["inference_failed"],1)
        self.assertEqual(row["agreement_on_scored"],.5)
        self.assertAlmostEqual(row["flagged_fraction_all_submitted"],1/3)
        self.assertNotIn("recall",row)
        json.dumps(row,allow_nan=False)

    def test_zero_scored(self):
        d=pd.DataFrame({"url":["a"],"domain_group":["one"]})
        r=agreement_row(d,{"a":(None,None)},.6,True,"a","warning")
        self.assertIsNone(r["agreement_on_scored"])
        self.assertEqual(r["flagged_fraction_all_submitted"],0)

    def test_diagnose_tiers(self):
        a=pd.DataFrame({"url":["https://one.example/warn","https://two.example/low","https://three.example/fail"],
                        "domain_group":["one.example","two.example","three.example"]})
        b=a.iloc[:1].copy()
        rows,tiers=diagnose(a,b,Detector())
        self.assertEqual(len(rows),8)
        self.assertEqual(tiers[0]["HIGH_RISK"],1)
        self.assertEqual(tiers[0]["LOW_RISK"],1)
        self.assertEqual(tiers[0]["UNSCORED"],1)
        self.assertNotIn("https://",json.dumps([rows,tiers]))

    def test_high_disabled(self):
        d=Detector();d.high=None
        a=pd.DataFrame({"url":["https://one.example/warn"],"domain_group":["one.example"]})
        rows,tiers=diagnose(a,a.iloc[:0],d)
        self.assertEqual(len(rows),3)
        self.assertEqual(tiers[0]["SUSPICIOUS"],1)
        self.assertEqual(tiers[0]["HIGH_RISK"],0)

if __name__=="__main__":
    unittest.main()

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from urllib.parse import urlsplit
import numpy as np
import pandas as pd

from src.evaluation.phishtrap_evaluation import screen_external, subgroup_audit, previous_feed_domains, REVISION
from src.evaluation.url_evaluation import sha_file

def validate(u):
    if not isinstance(u,str) or urlsplit(u).scheme not in ("http","https") or not urlsplit(u).hostname:
        raise ValueError("invalid")
    return u.strip()

def extractor(host):
    parts=host.split(".")
    return SimpleNamespace(domain=parts[-2],suffix=parts[-1])

def row(name,label=1,source=None,**kw):
    url=f"https://{name}.example/fixture" if label==1 else f"https://{name}.example/"
    return dict(url=url,label=label,source=source or ("phishstats" if label==1 else "tranco"),
        canonical_url=url,first_seen="2026-12-01",last_seen="2026-12-25",collected_at="2026-12-26",**{})|kw

def screen(rows,known=None,cap=5000):
    return screen_external(pd.DataFrame(rows),known or set(),validate,extractor,cap)

class PhishTrapTests(unittest.TestCase):
    def test_source_and_label_screen(self):
        rows=[row("p"),row("n",0),row("other",source="other"),row("bad",0,"phishstats"),
              row("invalid",label=3),row("badurl",url="invalid"),row("open",source="openphish")]
        sample,audit=screen(rows)
        self.assertEqual(len(sample),2)
        self.assertEqual(audit["invalid_label"],1)
        self.assertEqual(audit["invalid_url_group_or_canonical_id"],1)
        self.assertEqual(audit["other_or_inconsistent_source_rows_excluded"],2)
        self.assertEqual(audit["openphish_identity_rows_excluded"],1)
    def test_duplicate_and_conflicting_aliases(self):
        a=row("duplicate")
        b=row("conflict")
        c=row("alias",0,canonical_url=b["canonical_url"])
        sample,audit=screen([row("p"),row("n",0),a,a.copy(),b,c])
        self.assertEqual(len(sample),3)
        self.assertEqual(audit["duplicate_rows"],1)
        self.assertEqual(audit["conflicting_label_rows"],2)
    def test_openphish_copy_and_prior_domain(self):
        op=row("open",source="openphish")
        dup=row("alias",canonical_url=op["canonical_url"])
        prior=row("prior")
        prioralias=row("prioralias",canonical_url=prior["canonical_url"])
        sample,audit=screen([row("p"),row("n",0),op,dup,prior,prioralias],{"prior.example"})
        self.assertEqual(len(sample),2)
        self.assertEqual(audit["openphish_identity_rows_excluded"],2)
        self.assertEqual(audit["previous_domain_rows_excluded"],2)
    def test_dates(self):
        sample,audit=screen([row("p"),row("n",0),
           row("old",first_seen="2025-12-01"),row("stale",first_seen="2026-11-01",last_seen="2026-11-26"),
           row("future",collected_at="2026-12-27"),row("malformed",last_seen="bad"),
           row("inverted",last_seen="2026-11-28")])
        self.assertEqual(len(sample),2)
        self.assertEqual(audit["invalid_date_rows"],2)
        self.assertEqual(audit["outside_fixed_date_window"],3)
    def test_cap_determinism(self):
        rows=[row(f"p{i}") for i in range(8)]+[row(f"n{i}",0) for i in range(4)]
        a,x=screen(rows,cap=3);b,y=screen(rows,cap=3)
        self.assertEqual(a.label.value_counts().to_dict(),{0:3,1:3})
        self.assertEqual(x["sample_sha256"],y["sample_sha256"])
        self.assertEqual(x["sampling_rows_excluded"],6)
        self.assertEqual(len(REVISION),40)
    def test_missing_class(self):
        with self.assertRaisesRegex(ValueError,"both proxy classes"):
            screen([row("p"),row("old",0,last_seen="2026-10-01")])
    def test_subgroup_coverage(self):
        s,_=screen([row("p"),row("n",0)])
        values=np.where(s.label.to_numpy()==1,.9,np.nan)
        res=subgroup_audit(s,values,.67)
        by_label={x["label"]:x for x in res["source"]}
        self.assertEqual(by_label[1]["flagged"],1)
        self.assertEqual(by_label[0]["scored"],0)
        self.assertIsNone(by_label[0]["flagged_fraction_scored"])
    def test_feed_provenance(self):
        with TemporaryDirectory() as t:
            root=Path(t);(root/"reports").mkdir();(root/"data/external").mkdir(parents=True)
            feed=root/"data/external/openphish_feed.txt"
            feed.write_text("https://feed.example/fixture\n")
            report=root/"reports/phase11b_openphish_ml_diagnostic_1.json"
            hashes={"config":"fixture"}
            r={"feed_sha256":sha_file(feed),"url_artifact_sha256":hashes,
               "reputation_matching_used_for_prediction":False,"notebook18_domain_reconstruction":True}
            report.write_text(json.dumps(r))
            groups,audit=previous_feed_domains(root,hashes,validate,extractor)
            self.assertEqual(groups,{"feed.example"})
            self.assertEqual(audit["report_sha256"][report.name],sha_file(report))
            feed.write_text("https://changed.example/fixture\n")
            with self.assertRaisesRegex(ValueError,"differs"):
                previous_feed_domains(root,hashes,validate,extractor)

if __name__=="__main__": unittest.main()

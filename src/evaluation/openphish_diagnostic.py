"""Private, local feed-to-ML agreement diagnostic. No reputation-based decisions."""
from __future__ import annotations

import hashlib
import json
import numpy as np
import pandas as pd

from src.evaluation.url_evaluation import group_url, SEED
from src.evaluation.phishtank_evaluation import score_unique
from src.intelligence.reputation import ReputationSnapshot

CAP = 5000


def prepare_snapshot(path, known_domains, validate, extractor, cap=CAP):
    """Use the existing exact parser, retaining local indicators only in memory."""
    if cap < 1:
        raise ValueError("Positive sample cap required.")
    snapshot = ReputationSnapshot.from_file(path)
    meta = snapshot.summary()
    rows = []
    invalid = 0
    # Deliberately local-only internal access. Never print or save this set.
    # ReputationSnapshot is the existing parser with strict size and syntax bounds.
    for indicator in sorted(snapshot._indicators):
        try:
            url = validate(indicator)
        except (TypeError, ValueError):
            invalid += 1
            continue
        group = group_url(url, validate, extractor)
        rows.append((url,group))
    data = pd.DataFrame(rows, columns=["url","domain_group"])
    if data.empty:
        raise ValueError("No snapshot indicators accepted by the URL detector.")
    data["recorded_domain"] = data.domain_group.isin(known_domains)
    data["group_available"] = data.domain_group.notna()
    all_sample = data.sample(n=min(cap,len(data)),random_state=SEED).reset_index(drop=True)
    outside = data.loc[data.group_available & ~data.recorded_domain]
    outside_sample = outside.sample(n=min(cap,len(outside)),random_state=SEED).reset_index(drop=True)
    assert meta["unique_indicators"] == len(data)+invalid
    assert not set(outside_sample.domain_group)&known_domains
    def info(sample):
        h=hashlib.sha256()
        for u in sample.url:
            h.update((json.dumps(u,ensure_ascii=True)+"\n").encode())
        return {"n":len(sample),"domain_groups":int(sample.domain_group.nunique()),
                "recorded_domain_rows":int(sample.recorded_domain.sum()),
                "group_unavailable_rows":int((~sample.group_available).sum()),
                "sample_sha256":h.hexdigest()}
    audit={
        "snapshot":meta,
        "unique_indicators":meta["unique_indicators"],
        "url_detector_invalid":invalid,"eligible_indicators":len(data),
        "eligible_recorded_domain_rows":int(data.recorded_domain.sum()),
        "eligible_domain_group_unavailable":int((~data.group_available).sum()),
        "eligible_outside_recorded_domains":len(outside),
        "all_feed_sample":info(all_sample),
        "outside_recorded_domain_sample":info(outside_sample),
        "cap":cap,"seed":SEED,
    }
    return all_sample, outside_sample, audit


def agreement_row(sample,scores,cutoff,calibrated,cohort,policy):
    """Feed-positive agreement; no claim of true labels, recall or accuracy."""
    vals=np.asarray([scores[u][int(calibrated)] for u in sample.url],dtype=float)
    scored=np.isfinite(vals)
    flagged=scored & (vals>=cutoff)
    n=len(vals); ns=int(scored.sum()); nw=int(flagged.sum())
    valid_group=sample.domain_group.notna().to_numpy()
    grouped=pd.DataFrame({"group":sample.domain_group.to_numpy(),
                          "flagged":flagged,"scored":scored})
    macro = grouped.loc[valid_group & scored].groupby("group").flagged.mean()
    return {"cohort":cohort,"policy":policy,"threshold":float(cutoff),
            "submitted":n,"scored":ns,"inference_failed":n-ns,
            "flagged_by_ml":nw,"below_threshold_scored":ns-nw,
            "agreement_on_scored":None if ns==0 else nw/ns,
            "flagged_fraction_all_submitted":None if n==0 else nw/n,
            "domain_macro_agreement_on_scored":None if macro.empty else float(macro.mean())}


def diagnose(all_sample,outside_sample,detector,*,complete_prior_screen=False):
    cohorts=[("All feed sample",all_sample)]
    if not outside_sample.empty:
        name="Outside all recorded experimental groups" if complete_prior_screen else "Outside locally recorded splits"
        cohorts.append((name,outside_sample))
    # Only the compiled frozen detector. No reputation matching, no message text.
    scores=score_unique(list(all_sample.url)+list(outside_sample.url),detector)
    policies=[("Raw at 0.5",0.5,False),
              ("Calibrated at 0.5",0.5,True),
              ("Frozen warning",detector.warning,True)]
    if detector.high is not None:
        policies.append(("Frozen high-risk",detector.high,True))
    rows=[agreement_row(d,scores,t,cal,n,p) for n,d in cohorts for p,t,cal in policies]
    tier_rows=[]
    for name,data in cohorts:
        counts={"cohort":name,"LOW_RISK":0,"SUSPICIOUS":0,"HIGH_RISK":0,"UNSCORED":0}
        for u in data.url:
            val=scores[u][1]
            if val is None:
                tier="UNSCORED"
            elif detector.high is not None and val>=detector.high:
                tier="HIGH_RISK"
            elif val>=detector.warning:
                tier="SUSPICIOUS"
            else:
                tier="LOW_RISK"
            counts[tier]+=1
        assert sum(counts[k] for k in ("LOW_RISK","SUSPICIOUS","HIGH_RISK","UNSCORED"))==len(data)
        warning=next(r for r in rows if r["cohort"]==name and r["policy"]=="Frozen warning")
        assert warning["flagged_by_ml"]==counts["SUSPICIOUS"]+counts["HIGH_RISK"]
        assert warning["inference_failed"]==counts["UNSCORED"]
        tier_rows.append(counts)
    return rows,tier_rows

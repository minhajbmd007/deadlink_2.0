"""Frozen, source-labeled external 2026 URL benchmark (offline scoring only)."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd
import numpy as np

from src.evaluation.url_evaluation import group_url, SEED, sha_file
from src.intelligence.reputation import ReputationSnapshot

REPOSITORY = "saidutta69/PhishTrap"
# User's verified metadata output, fixed before evaluating model scores.
REVISION = "f85dfc27a01410562595101b898b09dcc92dbb51"
FILE = "data/phishtrap_full.parquet"
COLUMNS = ("url","label","source","canonical_url","first_seen","last_seen","collected_at")
START_YEAR = pd.Timestamp("2026-01-01",tz="UTC")
RECENT_START = pd.Timestamp("2026-11-27",tz="UTC")
END_EXCLUSIVE = pd.Timestamp("2026-12-27",tz="UTC")
CAP = 5000
POSITIVE_SOURCES = frozenset({"phishing_database","phishstats"})
CONTROL_SOURCE = "tranco"


def previous_feed_domains(root, frozen_hashes, validate, extractor):
    """Require the same local feed already evaluated in Notebook 20."""
    root=Path(root)
    reports=sorted((root/"reports").glob("phase11b_openphish_ml_diagnostic_*.json"))
    if not reports:
        raise FileNotFoundError("Complete Notebook 20 and save its aggregate report.")
    feed_path=root/"data/external/openphish_feed.txt"
    snapshot=ReputationSnapshot.from_file(feed_path)
    digest=snapshot.sha256
    report_hashes={}
    strict=False
    for path in reports:
        r=json.loads(path.read_text(encoding="utf-8"))
        if (r.get("feed_sha256")!=digest or r.get("url_artifact_sha256")!=frozen_hashes
                or r.get("reputation_matching_used_for_prediction") is not False):
            raise ValueError("Earlier OpenPhish diagnostic differs from current snapshot/artifacts. Review the reports.")
        strict |= r.get("notebook18_domain_reconstruction") is True
        report_hashes[path.name]=sha_file(path)
    if not strict:
        raise ValueError("Notebook 20 strict reconstruction report not found.")
    groups={g for u in snapshot._indicators if (g:=group_url(u,validate,extractor)) is not None}
    if sha_file(feed_path)!=digest:
        raise RuntimeError("Local feed changed while reading.")
    return groups,{"feed_sha256":digest,"unique_indicators":len(snapshot._indicators),
                   "domain_groups":len(groups),"report_sha256":report_hashes}


def _counts(data, cols):
    result=[]
    for keys,n in data.groupby(cols,dropna=False).size().items():
        if not isinstance(keys,tuple):
            keys=(keys,)
        row={c:(int(v) if c=="label" else str(v)) for c,v in zip(cols,keys)}
        result.append({**row,"n":int(n)})
    return result


def _identity_closure(d, mask):
    """Expand exclusions through shared exact URL or provider-canonical ID."""
    mask=mask.copy()
    while mask.any():
        expanded=d.url.isin(d.loc[mask,"url"])|d.canonical_url.isin(d.loc[mask,"canonical_url"])
        if expanded.equals(mask):
            break
        mask=expanded
    return mask


def screen_external(raw, known, validate, extractor, cap=CAP):
    """Screen full pinned dataset once; no scores or provider features used for sampling."""
    if cap<1:
        raise ValueError("Positive cap required.")
    d=raw[list(COLUMNS)].copy()
    audit={"input_rows":len(d)}
    # Require known binary labels. Treat invalid labels as excluded, never infer them.
    numeric=pd.to_numeric(d.label,errors="coerce")
    keep=numeric.isin([0,1])
    audit["invalid_label"]=int((~keep).sum())
    d=d.loc[keep].copy()
    d["label"]=numeric.loc[keep].astype(int)
    d["source"]=d.source.astype("string").str.strip().str.lower().fillna("")
    # ID of a provider-canonical URL is only used for dedup and overlap.
    d["canonical_url"]=d.canonical_url.astype("string").str.strip().fillna("")
    def checked(v):
        try:
            return validate(v)
        except (ValueError,TypeError):
            return None
    d["url"]=d.url.map(checked)
    d["domain_group"]=d.url.map(lambda u:group_url(u,validate,extractor))
    valid=d.url.notna()&d.domain_group.notna()&d.canonical_url.ne("")
    audit["invalid_url_group_or_canonical_id"]=int((~valid).sum())
    d=d.loc[valid].copy()
    # Detect URL or canonical-ID conflicts across *all* valid provider labels,
    # before dropping unwanted sources. Exclude every row in a conflict.
    u=d.groupby("url").label.nunique()
    c=d.groupby("canonical_url").label.nunique()
    conflict=_identity_closure(d,d.url.isin(u[u>1].index)|d.canonical_url.isin(c[c>1].index))
    audit["conflicting_label_rows"]=int(conflict.sum())
    d=d.loc[~conflict].copy()
    # Remove all copies of exact or canonical identities with explicit OpenPhish
    # provenance, including a duplicate attributed to another allowed feed.
    excluded=_identity_closure(d,d.source.eq("openphish").astype(bool))
    audit["openphish_identity_rows_excluded"]=int(excluded.sum())
    d=d.loc[~excluded].copy()
    overlap=_identity_closure(d,d.domain_group.isin(known))
    audit["previous_domain_rows_excluded"]=int(overlap.sum())
    d=d.loc[~overlap].copy()
    allowed=((d.label==1)&d.source.isin(POSITIVE_SOURCES))|((d.label==0)&d.source.eq(CONTROL_SOURCE))
    audit["other_or_inconsistent_source_rows_excluded"]=int((~allowed).sum())
    d=d.loc[allowed].copy()
    for key in ("first_seen","last_seen","collected_at"):
        d[key]=pd.to_datetime(d[key],errors="coerce",utc=True,format="ISO8601")
    valid_dates=(d.first_seen.notna()&d.last_seen.notna()&d.collected_at.notna()&
                 (d.last_seen>=d.first_seen))
    audit["invalid_date_rows"]=int((~valid_dates).sum())
    d=d.loc[valid_dates].copy()
    # Same last-seen window for both classes; date-only fields are treated as UTC days.
    recent=(d.first_seen>=START_YEAR)&(d.collected_at>=START_YEAR)&(d.last_seen>=RECENT_START)&(
        d.last_seen<END_EXCLUSIVE)&(d.first_seen<END_EXCLUSIVE)&(d.collected_at<END_EXCLUSIVE)
    audit["outside_fixed_date_window"]=int((~recent).sum())
    d=d.loc[recent].copy()
    # Stable selection within duplicates; data order and fixed seed are reproducible.
    d=d.sort_values(["last_seen","source","url"],ascending=[False,True,True],kind="stable")
    n=len(d)
    d=d.drop_duplicates("url").drop_duplicates("canonical_url").copy()
    audit["duplicate_rows"]=n-len(d)
    audit["eligible_rows"]=len(d)
    audit["eligible_by_source_and_label"]=_counts(d,["label","source"])
    if set(d.label)!={0,1}:
        raise ValueError("After predeclared source/date/domain screening, both proxy classes are required. Do not silently relax filters.")
    parts=[g.sample(n=min(cap,len(g)),random_state=SEED) for _,g in d.groupby("label",sort=True)]
    sample=pd.concat(parts).sample(frac=1,random_state=SEED).reset_index(drop=True)
    audit["sampling_rows_excluded"]=len(d)-len(sample)
    audit["sample_rows"]=len(sample)
    audit["sample_domain_groups"]=int(sample.domain_group.nunique())
    audit["sample_mixed_label_groups"]=int((sample.groupby("domain_group").label.nunique()>1).sum())
    audit["sample_by_source_and_label"]=_counts(sample,["label","source"])
    audit["sample_first_seen_min"]=sample.first_seen.min().isoformat()
    audit["sample_first_seen_max"]=sample.first_seen.max().isoformat()
    audit["sample_last_seen_min"]=sample.last_seen.min().isoformat()
    audit["sample_last_seen_max"]=sample.last_seen.max().isoformat()
    audit["positive_first_seen_in_recent_window"]=int(((sample.label==1)&(sample.first_seen>=RECENT_START)).sum())
    h=hashlib.sha256()
    for r in sample.itertuples(index=False):
        h.update((json.dumps([r.url,int(r.label),r.source,r.first_seen.isoformat(),r.last_seen.isoformat(),r.collected_at.isoformat()],ensure_ascii=True)+"\n").encode())
    audit["sample_sha256"]=h.hexdigest()
    assert not set(sample.domain_group)&known
    assert audit["input_rows"]==sum(audit[k] for k in (
        "invalid_label","invalid_url_group_or_canonical_id","conflicting_label_rows",
        "openphish_identity_rows_excluded","other_or_inconsistent_source_rows_excluded",
        "invalid_date_rows","outside_fixed_date_window","duplicate_rows",
        "previous_domain_rows_excluded","sampling_rows_excluded","sample_rows"))
    return sample,audit


def subgroup_audit(sample, cal, cutoff):
    """Expose label/source and URL-shape confounding, without raw examples."""
    d=sample[["label","source"]].copy()
    d["scheme"]=sample.url.map(lambda u:urlsplit(u).scheme.lower())
    d["nonroot_path"]=sample.url.map(lambda u:bool(urlsplit(u).path not in ("","/")))
    d["query_present"]=sample.url.map(lambda u:bool(urlsplit(u).query))
    d["recent_first_seen"]=sample.first_seen>=RECENT_START
    d["scored"]=np.isfinite(cal)
    d["flagged"]=d.scored&(np.asarray(cal)>=cutoff)
    ans={}
    for feature in ("source","scheme","nonroot_path","query_present","recent_first_seen"):
        rows=[]
        for (label,value),part in d.groupby(["label",feature],dropna=False):
            n=len(part); scored=int(part.scored.sum()); flagged=int(part.flagged.sum())
            rows.append({"label":int(label),"value":str(value),"submitted":n,"scored":scored,
                         "flagged":flagged,"flagged_fraction_scored":None if not scored else flagged/scored})
        ans[feature]=rows
    return ans

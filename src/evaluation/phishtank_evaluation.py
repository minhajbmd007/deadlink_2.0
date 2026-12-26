"""Positive-only, offline evaluation of an operator-downloaded PhishTank CSV.

The file's labels/status are provider assertions. No URL is contacted, and
no per-URL predictions, indicator strings or domain names are printed/saved.
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hashlib
import json
import re

import numpy as np
import pandas as pd

from src.evaluation.url_evaluation import group_url, sha_file, wilson, SEED, REPO, select_shards

COLUMNS = ("url", "submission_time", "verified", "verification_time", "online")
MAX_FILE_BYTES = 128 * 1024 * 1024
DAYS = 30
CAP = 5000
IST = timezone(timedelta(hours=5,minutes=30))


def load_snapshot(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError("Save the official PhishTank CSV as data/external/phishtank_online_valid.csv.")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("Snapshot exceeds the 128 MiB local evaluation limit.")
    digest = sha_file(path)
    try:
        raw = pd.read_csv(path, usecols=list(COLUMNS), dtype=str,
                          keep_default_na=False, encoding="utf-8-sig",
                          on_bad_lines="error")
    except (ValueError, UnicodeError, pd.errors.ParserError):
        raise ValueError("Invalid PhishTank CSV or missing required columns; verify the download.") from None
    if digest != sha_file(path):
        raise RuntimeError("Snapshot changed during load.")
    return raw, digest


def day_window(snapshot_day):
    """Thirty calendar days ending on operator-reported IST download day."""
    if not isinstance(snapshot_day,str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", snapshot_day):
        raise ValueError("Enter the actual snapshot download day as YYYY-MM-DD.")
    start_day = datetime.strptime(snapshot_day,"%Y-%m-%d").replace(tzinfo=IST)
    end = start_day + timedelta(days=1)
    start = end - timedelta(days=DAYS)
    return pd.Timestamp(start).tz_convert("UTC"), pd.Timestamp(end).tz_convert("UTC")


def select_recent(raw, snapshot_day, known, validate, extractor, cap=CAP):
    if cap < 1:
        raise ValueError("Positive sampling limit required.")
    start,end=day_window(snapshot_day)
    d=raw[list(COLUMNS)].copy()
    stats={"input_rows":len(d),"snapshot_day_ist":snapshot_day,
           "window_start_utc_inclusive":start.isoformat(),
           "window_end_utc_exclusive":end.isoformat()}
    status=d.verified.str.strip().str.lower().eq("yes") & d.online.str.strip().str.lower().eq("yes")
    status=status.fillna(False)
    stats["not_verified_or_online"]=int((~status).sum())
    d=d.loc[status].copy()
    # PhishTank documents ISO 8601 timestamps with timezone offsets. Reject
    # missing/malformed dates and dates without explicit time zone.
    def parse(series):
        explicit=series.str.strip().str.contains(r"(?:Z|[+-]\d{2}:?\d{2})$",regex=True,na=False)
        return pd.to_datetime(series.where(explicit),utc=True,errors="coerce",format="ISO8601")
    d["submitted"]=parse(d.submission_time)
    d["verified_at"]=parse(d.verification_time)
    temporal=d.submitted.notna() & d.verified_at.notna() & (d.verified_at>=d.submitted)
    stats["invalid_dates_or_order"]=int((~temporal).sum())
    d=d.loc[temporal].copy()
    recent=(d.submitted>=start)&(d.submitted<end)&(d.verified_at<end)
    stats["outside_recent_window"]=int((~recent).sum())
    d=d.loc[recent].copy()
    def checked(value):
        try:
            return validate(value)
        except (TypeError,ValueError):
            return None
    d["url"]=d.url.map(checked)
    d["domain_group"]=d.url.map(lambda u:group_url(u,validate,extractor))
    stats["invalid_url"]=int(d.domain_group.isna().sum())
    d=d.dropna(subset=["domain_group"]).copy()
    stats["duplicate_rows"]=int(d.url.duplicated().sum())
    # Pick the latest verification metadata for exact URL duplicates.
    d=d.sort_values("verified_at",kind="stable",ascending=False).drop_duplicates("url").copy()
    d["previous_domain"]=d.domain_group.isin(known)
    stats["eligible_recent_unique"]=len(d)
    stats["overlaps_recorded_prior_domains"]=int(d.previous_domain.sum())
    stats["eligible_new_domain_rows"]=int((~d.previous_domain).sum())
    if d.empty:
        raise ValueError("No validated recent phishing records in the fixed window. Check dates and file; do not silently alter the window.")
    all_recent=d.sample(n=min(cap,len(d)),random_state=SEED).reset_index(drop=True)
    novel=d.loc[~d.previous_domain]
    novel=novel.sample(n=min(cap,len(novel)),random_state=SEED).reset_index(drop=True)
    def cohort_info(sample):
        digest=hashlib.sha256()
        for row in sample.itertuples(index=False):
            digest.update((json.dumps([row.url,row.submitted.isoformat(),row.verified_at.isoformat()],ensure_ascii=True)+"\n").encode())
        return {"n":len(sample),"domain_groups":int(sample.domain_group.nunique()),
                "known_domain_rows":int(sample.previous_domain.sum()),
                "submission_min_utc":None if sample.empty else sample.submitted.min().isoformat(),
                "submission_max_utc":None if sample.empty else sample.submitted.max().isoformat(),
                "sample_sha256":digest.hexdigest()}
    stats["all_recent_sample"]=cohort_info(all_recent)
    stats["new_domain_sample"]=cohort_info(novel)
    assert not set(novel.domain_group)&known
    assert stats["input_rows"]==sum(stats[k] for k in ("not_verified_or_online","invalid_dates_or_order",
        "outside_recent_window","invalid_url","duplicate_rows","eligible_recent_unique"))
    return all_recent,novel,stats


def prior_report(root, revision, holdout, engine_hashes, split_audit):
    """Do not silently ignore any distinct Notebook 18 evaluation cohort."""
    root=Path(root)
    paths=sorted((root/"reports").glob("phase11_url_evaluation_*.json"))
    if not paths:
        raise FileNotFoundError("Run Notebook 18 Cell 7 before this evaluation.")
    old_path=root/"reports/url_heldout_manifest.json"
    old_hash=sha_file(old_path)
    expected,_=select_shards(holdout["selected_official_test_files"]+holdout["reserved_other_test_files"],holdout,revision)
    reports=[]
    for path in paths:
        r=json.loads(path.read_text(encoding="utf-8"))
        if (r.get("repository")!=REPO or r.get("revision")!=revision or
            r.get("selected_files")!=expected or r.get("prior_manifest_sha256")!=old_hash or
            r.get("url_artifact_sha256")!=engine_hashes or
            r.get("recorded_split_audit")!=split_audit):
            raise ValueError("A Notebook 18 report differs from the frozen protocol. Review the historical manifests.")
        reports.append(r)
    samples={r["screening"]["sample_sha256"] for r in reports}
    if len(samples)!=1:
        raise ValueError("Multiple different historical cohorts recorded; all must be screened before continuing.")
    return reports[-1], {p.name:sha_file(p) for p in paths}


def score_unique(urls, detector, batch_size=128):
    """Score each distinct URL once, track failed scores rather than dropping them."""
    unique=list(dict.fromkeys(urls))
    out={}
    def evaluate(batch):
        values=detector.predict_batch(batch)
        if len(values)!=len(batch):
            raise ValueError("Unexpected prediction length.")
        a=np.asarray([[r["raw_score"],r["calibrated_score"]] for r in values],dtype=float)
        if a.shape!=(len(batch),2) or not np.isfinite(a).all() or np.any((a<0)|(a>1)):
            raise ValueError("Invalid score batch.")
        return a
    for i in range(0,len(unique),batch_size):
        batch=unique[i:i+batch_size]
        try:
            a=evaluate(batch)
            out.update({u:tuple(map(float,s)) for u,s in zip(batch,a)})
        except Exception:
            for u in batch:
                try:
                    out[u]=tuple(map(float,evaluate([u])[0]))
                except Exception:
                    out[u]=(None,None)
    return out


def summarize_positive(sample, scores, cutoff, *, calibrated, cohort, policy):
    """All records have positive provider labels; no precision/FPR/AUC claim."""
    values=np.asarray([scores[u][int(calibrated)] for u in sample.url],dtype=float)
    scored=np.isfinite(values)
    flagged=scored & (values>=cutoff)
    n=len(values); ns=int(scored.sum()); tp=int(flagged.sum())
    fn=ns-tp
    rates=pd.DataFrame({"g":sample.domain_group.to_numpy(),"scored":scored,"flagged":flagged})
    macro=rates.loc[rates.scored].groupby("g").flagged.mean()
    macro_all=rates.groupby("g").flagged.mean()
    return {"cohort":cohort,"policy":policy,"threshold":float(cutoff),
            "submitted":n,"scored":ns,"inference_failed":n-ns,
            "flagged":tp,"below_threshold_scored":fn,
            "recall_scored":None if not ns else tp/ns,
            "recall_all_failures_counted_as_missed":None if not n else tp/n,
            "recall_scored_ci95_naive":wilson(tp,ns),
            "domain_macro_recall_scored":None if macro.empty else float(macro.mean()),
            "domain_macro_recall_all":None if macro_all.empty else float(macro_all.mean())}

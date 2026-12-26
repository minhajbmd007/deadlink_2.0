"""Offline research evaluation helpers. Never requests a submitted URL."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
import hashlib
import ipaddress
import json
import math
import re

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, average_precision_score, confusion_matrix,
    brier_score_loss, log_loss,
)

REPO = "phreshphish/phreshphish"
SEED = 42
PER_CLASS_CAP = 5000
MAX_SHARDS = 4
REQUIRED_SPLITS = ("train", "validation", "test", "phreshphish_train",
                   "phreshphish_validation", "phreshphish_url_holdout")


def sha_file(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def select_shards(files, prior, revision):
    """Require exact partition of the pinned dataset's test files."""
    if not re.fullmatch(r"[0-9a-fA-F]{40}", revision):
        raise ValueError("Expected the original immutable dataset commit SHA.")
    if prior.get("repository") != REPO or prior.get("revision") != revision:
        raise ValueError("Dataset revision does not match Notebook 9.")
    actual = sorted(f for f in files if re.fullmatch(r"data/test-[^/]+\.parquet", f))
    old = prior["selected_official_test_files"]
    unused = prior["reserved_other_test_files"]
    if (not old or len(set(old)) != len(old) or len(set(unused)) != len(unused)
            or set(old) & set(unused) or set(actual) != set(old) | set(unused)):
        raise ValueError("Prior test-shard inventory is inconsistent; stop and review.")
    if not unused:
        raise ValueError("No unused official test shards remain. A new independently labeled corpus is required.")
    unused = sorted(unused)
    indices = np.linspace(0, len(unused)-1, min(MAX_SHARDS, len(unused)), dtype=int)
    selected = [unused[i] for i in indices]
    return selected, [f for f in unused if f not in selected]


def known_domains(root):
    result = set()
    counts = {}
    for split in REQUIRED_SPLITS:
        path = Path(root) / "data" / "processed" / (split + ".csv")
        if not path.is_file():
            raise FileNotFoundError(f"Required recorded split missing: {split}.csv")
        groups = pd.read_csv(path, usecols=["domain_group"])["domain_group"]
        if groups.empty or groups.isna().any() or not groups.map(lambda x: isinstance(x, str) and bool(x.strip())).all():
            raise ValueError(f"Missing or malformed domain groups: {split}.csv")
        values = {x.strip().lower().rstrip(".") for x in groups}
        counts[split] = {"rows": len(groups), "groups": len(values), "sha256": sha_file(path)}
        result.update(values)
    return result, counts


def group_url(url, validate, extractor):
    try:
        url = validate(url)
        host = urlsplit(url).hostname.lower().rstrip(".")
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
        info = extractor(host)
        return f"{info.domain}.{info.suffix}" if info.domain and info.suffix else host
    except (TypeError, ValueError, AttributeError):
        return None


def screen(raw, known, validate, extractor, cap=PER_CLASS_CAP):
    """Label, validity, conflict, duplicate, domain and sample screening."""
    if cap < 1:
        raise ValueError("Sampling cap must be positive.")
    counts = {"input_rows": len(raw)}
    d = raw[["url", "label", "date"]].copy()
    keep = d["label"].isin(["benign", "phish"])
    counts["invalid_label"] = int((~keep).sum())
    d = d.loc[keep].copy()
    # Never display the records; lexical form matches validated runtime input.
    def checked(value):
        try:
            return validate(value)
        except (TypeError, ValueError):
            return None
    d["url"] = d["url"].map(checked)
    d["domain_group"] = d["url"].map(lambda x: group_url(x, validate, extractor))
    counts["invalid_url"] = int(d["domain_group"].isna().sum())
    d = d.dropna(subset=["domain_group"]).copy()
    conflicts = d.groupby("url")["label"].nunique()
    mask = d["url"].isin(conflicts[conflicts > 1].index)
    counts["conflicting_rows"] = int(mask.sum())
    d = d.loc[~mask].copy()
    counts["duplicate_rows"] = int(d["url"].duplicated().sum())
    d = d.drop_duplicates("url").copy()
    overlap = d["domain_group"].isin(known)
    counts["recorded_domain_overlap"] = int(overlap.sum())
    d = d.loc[~overlap].copy()
    d["is_phishing"] = d["label"].map({"benign": 0, "phish": 1}).astype(int)
    counts["eligible_rows"] = len(d)
    counts["eligible_classes"] = {str(k): int(v) for k, v in d["is_phishing"].value_counts().items()}
    if set(d["is_phishing"]) != {0, 1}:
        raise ValueError("Eligible data lacks both classes; no comparative evaluation.")
    parts = [g.sample(n=min(cap, len(g)), random_state=SEED)
             for _, g in d.groupby("is_phishing", sort=True)]
    sample = pd.concat(parts).sample(frac=1, random_state=SEED).reset_index(drop=True)
    counts["sampling_excluded"] = len(d)-len(sample)
    counts["evaluated_rows"] = len(sample)
    counts["evaluated_classes"] = {str(k): int(v) for k,v in sample["is_phishing"].value_counts().items()}
    counts["evaluated_domain_groups"] = int(sample["domain_group"].nunique())
    # Aggregate digest identifies this sample without publishing raw URLs.
    dig = hashlib.sha256()
    for row in sample.itertuples(index=False):
        dig.update((json.dumps([row.url, row.is_phishing, str(row.date)], ensure_ascii=True)+"\n").encode())
    counts["sample_sha256"] = dig.hexdigest()
    dates = pd.to_datetime(sample["date"], errors="coerce", utc=True)
    counts["date_min_utc"] = None if dates.isna().all() else dates.min().isoformat()
    counts["date_max_utc"] = None if dates.isna().all() else dates.max().isoformat()
    counts["unparsed_dates"] = int(dates.isna().sum())
    return sample, counts


def score_batches(urls, detector, original, batch_size=128):
    """No silent drop: arrays use NaN to mark failed predictions."""
    urls = list(urls)
    raw = np.full(len(urls), np.nan)
    cal = np.full(len(urls), np.nan)
    baseline = np.full(len(urls), np.nan)
    def score_robust(values):
        results = detector.predict_batch(values)
        if len(results) != len(values):
            raise ValueError("Unexpected batch length.")
        a = np.asarray([[r["raw_score"], r["calibrated_score"]] for r in results], dtype=float)
        if a.shape != (len(values), 2) or not np.isfinite(a).all() or np.any((a<0)|(a>1)):
            raise ValueError("Invalid model output.")
        return a
    def score_original(values):
        if set(original.classes_) != {0, 1}:
            raise ValueError("Invalid original classifier classes.")
        a = np.asarray(original.predict_proba(values), dtype=float)[:, list(original.classes_).index(1)]
        if a.shape != (len(values),) or not np.isfinite(a).all() or np.any((a<0)|(a>1)):
            raise ValueError("Invalid baseline output.")
        return a
    for i in range(0, len(urls), batch_size):
        chunk = urls[i:i+batch_size]
        for func, targets in [(score_robust, (raw,cal)), (score_original, (baseline,))]:
            try:
                values = func(chunk)
                for j, target in enumerate(targets):
                    target[i:i+len(chunk)] = values[:,j] if len(targets)==2 else values
            except Exception:
                # Retry only the failed batch individually. Never print model exceptions with URLs.
                for k,u in enumerate(chunk):
                    try:
                        values = func([u])
                        for j,target in enumerate(targets):
                            target[i+k] = values[0,j] if len(targets)==2 else values[0]
                    except Exception:
                        continue
    return raw, cal, baseline


def wilson(k, n):
    if not n:
        return [None,None]
    z=1.959963984540054
    p=k/n
    den=1+z*z/n
    center=(p+z*z/(2*n))/den
    width=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/den
    return [max(0.,center-width), min(1.,center+width)]


def metric_row(name, y, scores, threshold, groups):
    """Metrics on explicitly supplied identical cohort; no threshold tuning."""
    y=np.asarray(y); scores=np.asarray(scores)
    if set(y)!={0,1} or not np.isfinite(scores).all():
        raise ValueError("Need finite scores and both classes.")
    pred=(scores>=threshold).astype(int)
    tn,fp,fn,tp=map(int,confusion_matrix(y,pred,labels=[0,1]).ravel())
    df=pd.DataFrame({"y":y,"pred":pred,"group":groups})
    pos=df.loc[df.y==1].groupby("group")["pred"].mean()
    neg=1-df.loc[df.y==0].groupby("group")["pred"].mean()
    return {
        "policy":name,"threshold":float(threshold),"n":len(y),
        "accuracy":float(accuracy_score(y,pred)),
        "balanced_accuracy":float(balanced_accuracy_score(y,pred)),
        "precision":float(precision_score(y,pred,zero_division=0)),
        "recall":float(recall_score(y,pred,zero_division=0)),
        "f1":float(f1_score(y,pred,zero_division=0)),
        "roc_auc":float(roc_auc_score(y,scores)),
        "average_precision":float(average_precision_score(y,scores)),
        "fpr":fp/(fp+tn),"fnr":fn/(fn+tp),"tn":tn,"fp":fp,"fn":fn,"tp":tp,
        "recall_ci95_naive":wilson(tp,tp+fn),"fpr_ci95_naive":wilson(fp,fp+tn),
        "domain_macro_recall":float(pos.mean()),"domain_macro_specificity":float(neg.mean()),
        "domain_macro_balanced_accuracy":float((pos.mean()+neg.mean())/2),
        "brier":float(brier_score_loss(y,scores)),"log_loss":float(log_loss(y,scores,labels=[0,1])),
    }


def feed_audit(snapshot, urls, y, cal, threshold):
    """Historical benchmark vs contemporary local feed. Not a classifier score."""
    now=datetime.now(timezone.utc)
    rows=[]
    for label in (0,1):
        counts={"label":label,"n":0,"listed":0,"not_listed":0,"lookup_failed":0,
                "listed_and_ml_warning":0,"listed_and_ml_no_warning":0,"listed_and_ml_unscored":0}
        for url,actual,score in zip(urls,y,cal):
            if actual!=label:
                continue
            counts["n"]+=1
            try:
                r=snapshot.lookup(url,now=now)
                if r["match"] is True:
                    counts["listed"]+=1
                    suffix="unscored" if not np.isfinite(score) else ("warning" if score>=threshold else "no_warning")
                    counts["listed_and_ml_"+suffix]+=1
                else:
                    counts["not_listed"]+=1
            except Exception:
                counts["lookup_failed"]+=1
        rows.append(counts)
    return {"snapshot":snapshot.summary(now=now),"by_label":rows,
            "interpretation":"Exact membership across different collection times; not feed accuracy or a fused classifier."}


def save_report(root, prefix, report):
    folder=Path(root)/"reports"
    folder.mkdir(exist_ok=True)
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path=folder/f"{prefix}_{stamp}.json"
    with path.open("x",encoding="utf-8") as f:
        json.dump(report,f,indent=2,allow_nan=False)
    return path

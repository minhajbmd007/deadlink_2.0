"""DEADLINK evidence fusion baseline (research only, no automatic blocking).

The frozen URL detector retains its original tiers. Text and reputation are
separate advisory evidence. No numerical fused probability is constructed.
Explicit URLs only: message text is not searched for embedded links.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
from collections.abc import Sequence

from src.detectors.url_detector import URLDetector, validate_url, risk_tier
from src.detectors.text_detector import TextDetector
from src.intelligence.reputation import ReputationSnapshot

ROOT = Path(__file__).resolve().parents[2]
POLICY_ID = "evidence_fusion_v1"
MAX_URLS = 20
TIERS = {"LOW_RISK": 0, "SUSPICIOUS": 1, "HIGH_RISK": 2}


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _sha(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _load_url_detector(root: Path):
    """Check earlier recorded thresholds; record current artifact hashes.
    Notebook 9 did not record estimator hashes, so these are not a historical
    identity proof. Only use your own trusted local joblib files.
    """
    model_dir = root / "models"
    config_path = model_dir / "url_risk_thresholds.json"
    config = _read_json(config_path)
    prior = _read_json(root / "reports" / "url_heldout_manifest.json")
    for field in ("warning_threshold", "high_risk_threshold"):
        if field not in config or field not in prior or config[field] != prior[field]:
            raise ValueError("URL threshold differs from Notebook 9; review frozen artifacts.")
    paths = {"config": config_path}
    for key in ("model_file", "calibrator_file"):
        name = config[key]
        if not isinstance(name, str) or Path(name).name != name:
            raise ValueError("Invalid URL model artifact filename.")
        paths[key] = model_dir / name
    hashes = {k: _sha(p) for k, p in paths.items()}
    detector = URLDetector.from_directory(model_dir)
    if hashes != {k: _sha(p) for k, p in paths.items()}:
        raise ValueError("URL artifacts changed during loading.")
    if detector.warning != prior["warning_threshold"] or detector.high != prior["high_risk_threshold"]:
        raise ValueError("Loaded URL policy differs from Notebook 9.")
    return detector, hashes


def _unavailable(reason: str) -> dict:
    return {"status": "UNAVAILABLE", "reason": reason, "decision_authority": False}


class RiskFusionEngine:
    """Combine evidence in a structured response, not a model-level ensemble."""

    def __init__(self, url_detector, text_detector=None, reputation=None, *,
                 url_artifact_sha256=None, text_load_state="NOT_CONFIGURED",
                 reputation_load_state="NOT_CONFIGURED"):
        self.url_detector = url_detector
        self.text_detector = text_detector
        self.reputation = reputation
        self.url_artifact_sha256 = dict(url_artifact_sha256 or {})
        self.text_load_state = text_load_state
        self.reputation_load_state = reputation_load_state

    @classmethod
    def from_project(cls, root: Path | str = ROOT, *, include_text=True, include_reputation=False):
        root = Path(root)
        url, hashes = _load_url_detector(root)
        # Critical URL startup errors are explicit; auxiliary modules may be unavailable.
        text = rep = None
        text_state = "DISABLED"
        rep_state = "DISABLED"
        if include_text:
            try:
                text = TextDetector.from_project(root)
                text_state = "READY"
            except Exception:
                text_state = "LOAD_FAILED"
        if include_reputation:
            try:
                rep = ReputationSnapshot.from_file(root / "data" / "external" / "openphish_feed.txt")
                rep_state = "READY"
            except (OSError, ValueError):
                rep_state = "LOAD_FAILED"
        return cls(url, text, rep, url_artifact_sha256=hashes,
                   text_load_state=text_state, reputation_load_state=rep_state)

    def _url_evidence(self, url: str) -> dict:
        try:
            result = self.url_detector.predict(url)
            raw, score = result["raw_score"], result["calibrated_score"]
            if not all(isinstance(v, (int, float)) and not isinstance(v, bool)
                       and math.isfinite(v) and 0 <= v <= 1 for v in (raw, score)):
                raise ValueError("Invalid URL scores")
            warning, high = self.url_detector.warning, self.url_detector.high
            if (result["warning_threshold"] != warning or result["high_risk_threshold"] != high
                    or result["risk_level"] != risk_tier(score, warning, high)):
                raise ValueError("URL result inconsistent with frozen policy")
            return {"status": "SCORED", "raw_score": float(raw),
                    "calibrated_score": float(score), "risk_level": result["risk_level"],
                    "warning_threshold": warning, "high_risk_threshold": high}
        except Exception:
            return _unavailable("URL_INFERENCE_FAILED")

    def _reputation_evidence(self, url: str) -> dict:
        if self.reputation is None:
            return _unavailable(self.reputation_load_state)
        try:
            result = self.reputation.lookup(url)
            if (result["decision_authority"] is not False
                    or not isinstance(result["match"], bool)
                    or result["status"] != ("LISTED" if result["match"] else "NOT_LISTED")
                    or result["freshness"] not in {"RECENT_LOCAL_FILE", "STALE_LOCAL_FILE", "CLOCK_UNCERTAIN"}):
                raise ValueError("Invalid reputation evidence")
            return {k: result[k] for k in ("status", "match", "freshness", "local_age_hours",
                                          "feed_sha256", "decision_authority")}
        except Exception:
            return _unavailable("REPUTATION_LOOKUP_FAILED")

    def _text_evidence(self, subject, body) -> dict:
        if not (subject or body):
            return {"status": "NOT_PROVIDED", "raw_score": None, "decision_authority": False}
        if self.text_detector is None:
            return {**_unavailable(self.text_load_state), "raw_score": None}
        try:
            result = self.text_detector.predict(subject=subject, body=body)
            if result["calibrated"] is not False or result["decision_authority"] is not False:
                raise ValueError("Unexpected text policy")
            score = result["raw_score"]
            if result["status"] == "NO_USABLE_TEXT":
                if score is not None:
                    raise ValueError("Unexpected empty-text score")
            elif result["status"] == "EXPERIMENTAL_EVIDENCE":
                if (not isinstance(score, (int, float)) or isinstance(score, bool)
                        or not math.isfinite(score) or not 0 <= score <= 1):
                    raise ValueError("Invalid text score")
            else:
                raise ValueError("Unexpected text evidence")
            return {k: result[k] for k in ("status", "raw_score", "calibrated",
                                          "model", "model_sha256", "decision_authority")}
        except Exception:
            return {**_unavailable("TEXT_INFERENCE_FAILED"), "raw_score": None}

    def assess(self, *, urls: Sequence[str] = (), subject: str | None = "", body: str | None = "") -> dict:
        if not isinstance(urls, (list, tuple)):
            raise TypeError("Provide explicit URLs as a list or tuple.")
        if len(urls) > MAX_URLS:
            raise ValueError(f"At most {MAX_URLS} URL entries per assessment.")
        if any(v is not None and not isinstance(v, str) for v in (subject, body)):
            raise TypeError("Subject and body must be strings or None.")

        # Process separately; one malformed URL cannot erase another URL's warning.
        # Store indices rather than raw URLs in the result, and deduplicate only
        # exact trimmed strings. No URL contents or message text are persisted.
        entries = []
        cached = {}
        advisory = []
        for index, value in enumerate(urls):
            try:
                url = validate_url(value)
            except (TypeError, ValueError):
                entries.append({"input_index": index, "url_model": {"status": "INVALID_URL"},
                                "reputation": {"status": "NOT_CHECKED", "decision_authority": False}})
                continue
            if url not in cached:
                cached[url] = (index, self._url_evidence(url), self._reputation_evidence(url))
            first, u, r = cached[url]
            entry = {"input_index": index, "url_model": dict(u), "reputation": dict(r)}
            if first != index:
                entry["duplicate_of"] = first
            elif r.get("match") is True:
                advisory.append({"input_index": index, "type": "SNAPSHOT_LISTED_ADVISORY",
                                 "freshness": r.get("freshness"),
                                 "note": "Manual review evidence only; not a tier override."})
            entries.append(entry)
        text = self._text_evidence(subject, body)
        scored = [entry["url_model"]["risk_level"] for entry in entries
                  if entry["url_model"]["status"] == "SCORED"]
        highest = max(scored, key=TIERS.__getitem__) if scored else None
        invalid = sum(e["url_model"]["status"] == "INVALID_URL" for e in entries)
        failed = len(entries) - len(scored) - invalid
        if highest in {"SUSPICIOUS", "HIGH_RISK"}:
            policy_status = "URL_WARNING_PRESENT"
        elif not entries:
            policy_status = "NO_URLS_PROVIDED"
        elif not scored:
            policy_status = "NO_URL_SCORE_AVAILABLE"
        elif len(scored) != len(entries):
            policy_status = "INCOMPLETE_URL_EVIDENCE"
        else:
            policy_status = "NO_URL_WARNING"
        # A warning may exist with partial coverage. A no-warning result is
        # asserted only for all supplied and scored URLs, never the whole email.
        return {
            "policy_id": POLICY_ID,
            "scope": "explicit supplied URLs; no message-level verdict",
            "url_policy_status": policy_status,
            "highest_scored_url_tier": highest,
            "url_coverage": {
                "submitted": len(entries), "unique_valid": len(cached),
                "scored": len(scored), "invalid": invalid, "inference_failed": failed,
                "complete": bool(entries) and len(scored) == len(entries),
            },
            "url_evidence": entries, "text_evidence": text,
            "reputation_advisories": advisory,
            "url_artifact_sha256": dict(self.url_artifact_sha256),
            "fused_probability": None, "message_verdict": None,
            "automatic_blocking": False,
            "note": "URL tiers are URL-only estimates. Advisory text and reputation never change them. "
                    "Missing evidence and no warning do not establish safety. Research baseline, not deployment validation.",
        }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url", action="append", default=[], help="Explicit URL; repeat for multiple")
    p.add_argument("--subject", default="")
    p.add_argument("--body", default="")
    p.add_argument("--include-reputation", action="store_true", help="Private permitted local research only")
    p.add_argument("--no-text", action="store_true")
    args = p.parse_args()
    engine = RiskFusionEngine.from_project(include_text=not args.no_text,
                                          include_reputation=args.include_reputation)
    print(json.dumps(engine.assess(urls=args.url, subject=args.subject, body=args.body),
                     indent=2, allow_nan=False))


if __name__ == "__main__":
    main()

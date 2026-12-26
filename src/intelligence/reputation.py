"""Offline exact-URL phishing feed lookup for personal academic research.

Never visits, resolves, expands or makes network requests to any indicator.
A match is feed evidence, not proof; absence never establishes safety.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FEED = ROOT / "data" / "external" / "openphish_feed.txt"
MAX_BYTES = 10 * 1024 * 1024
MAX_LINES = 100_000
MAX_URL = 8192
# Project review window; not a statement about publication time or feed SLA.
MAX_LOCAL_AGE = timedelta(hours=24)
SOURCE = "OpenPhish Community Feed (operator-supplied local snapshot)"


def validate_indicator(value: str) -> str:
    """Minimal HTTP(S) syntax checks; preserve exact lexical representation."""
    if not isinstance(value, str):
        raise TypeError("URL must be a string.")
    url = value.strip()
    if not url or len(url) > MAX_URL:
        raise ValueError("Empty or oversized URL.")
    if "\\" in url or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("Unsupported URL characters.")
    try:
        parsed = urlsplit(url)
        _ = parsed.port
        host = parsed.hostname
    except ValueError as exc:
        raise ValueError("Malformed URL authority.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not host or not host.rstrip("."):
        raise ValueError("Expected an absolute HTTP(S) URL.")
    return url


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def age_details(mtime: datetime, now: datetime) -> tuple[str, float]:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("Use a timezone-aware clock.")
    age = now - mtime
    hours = age.total_seconds() / 3600
    if age < timedelta(0):
        return "CLOCK_UNCERTAIN", hours
    if age > MAX_LOCAL_AGE:
        return "STALE_LOCAL_FILE", hours
    return "RECENT_LOCAL_FILE", hours


@dataclass(frozen=True)
class ReputationSnapshot:
    _indicators: frozenset[str] = field(repr=False)
    sha256: str
    modified_utc: datetime
    imported_utc: datetime
    line_count: int
    blank_count: int
    rejected_count: int
    duplicate_count: int

    @classmethod
    def from_file(cls, path: Path | str = DEFAULT_FEED) -> ReputationSnapshot:
        """Load a user-downloaded authorized one-URL-per-line UTF-8 text file."""
        with Path(path).open("rb") as stream:
            before = os.fstat(stream.fileno())
            raw = stream.read(MAX_BYTES + 1)
            after = os.fstat(stream.fileno())
        if len(raw) > MAX_BYTES:
            raise ValueError("Feed exceeds the local size limit.")
        if before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
            raise ValueError("Feed changed during loading; try a stable local copy.")
        if not raw:
            raise ValueError("Feed is empty.")
        try:
            lines = raw.decode("utf-8-sig").splitlines()
        except UnicodeDecodeError as exc:
            raise ValueError("Expected a UTF-8 text feed.") from exc
        if len(lines) > MAX_LINES:
            raise ValueError("Feed exceeds the line limit.")
        indicators = set()
        blank = rejected = duplicate = 0
        for line in lines:
            if not line.strip():
                blank += 1
                continue
            try:
                url = validate_indicator(line)
            except ValueError:
                rejected += 1
                continue
            if url in indicators:
                duplicate += 1
            indicators.add(url)
        if not indicators:
            raise ValueError("Feed contains no usable HTTP(S) indicators.")
        return cls(frozenset(indicators), hashlib.sha256(raw).hexdigest(),
                   datetime.fromtimestamp(before.st_mtime, timezone.utc),
                   utc_now(), len(lines), blank, rejected, duplicate)

    def summary(self, *, now: datetime | None = None) -> dict:
        state, hours = age_details(self.modified_utc, now if now is not None else utc_now())
        return {
            "source": SOURCE, "feed_sha256": self.sha256,
            "local_modified_utc": self.modified_utc.isoformat(),
            "imported_utc": self.imported_utc.isoformat(),
            "local_age_hours": round(hours, 3), "freshness": state,
            "freshness_basis": "Local file modification time; publication time unverified",
            "max_local_age_hours": MAX_LOCAL_AGE.total_seconds() / 3600,
            "line_count": self.line_count, "unique_indicators": len(self._indicators),
            "blank_lines": self.blank_count, "rejected_lines": self.rejected_count,
            "duplicate_lines": self.duplicate_count,
            "matching": "exact lexical URL after trimming outer whitespace",
        }

    def lookup(self, url: str, *, now: datetime | None = None) -> dict:
        key = validate_indicator(url)
        summary = self.summary(now=now)
        found = key in self._indicators
        return {
            "source": SOURCE, "match": found,
            "status": "LISTED" if found else "NOT_LISTED",
            "freshness": summary["freshness"],
            "local_age_hours": summary["local_age_hours"],
            "feed_sha256": self.sha256, "decision_authority": False,
            "note": "Local snapshot evidence only. Not listed does not mean safe. "
                    "Local file age does not verify feed publication time.",
        }

    def self_check(self) -> dict:
        """Check membership mechanics without printing any live indicator."""
        now = utc_now()
        listed = self.lookup(min(self._indicators), now=now)
        # A reserved control URL is not a real phishing website.
        # Ensure this constructed control is absent even in a malformed fixture.
        control = "https://example.invalid/deadlink-control"
        while control in self._indicators:
            control += "-x"
        absent = self.lookup(control, now=now)
        return {"listed_control_found": listed["match"],
                "absent_control_found": absent["match"],
                "note": "Membership self-check only; not detection accuracy."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--feed", type=Path, default=DEFAULT_FEED)
    parser.add_argument("--url", help="URL string to check locally; never contacted")
    args = parser.parse_args()
    try:
        snapshot = ReputationSnapshot.from_file(args.feed)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Feed unavailable: {exc}\n")
    result = snapshot.summary() if args.url is None else snapshot.lookup(args.url)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()

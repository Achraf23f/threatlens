"""Correlate extracted indicators with a user-supplied local feed."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from threatlens.feed import FeedEntry, load_feed
from threatlens.ioc import IOC, extract_iocs


def _matched_feed_entries(ioc: IOC, feed: list[FeedEntry]) -> list[FeedEntry]:
    exact = [
        entry for entry in feed
        if entry.indicator_type == ioc.indicator_type
        and entry.normalized == ioc.normalized
    ]
    if exact:
        return exact

    # A URL can also match a domain IOC by its normalized host.
    if ioc.indicator_type == "url":
        host = urlsplit(ioc.normalized).hostname
        if host:
            return [
                entry for entry in feed
                if entry.indicator_type == "domain" and entry.normalized == host
            ]
    return []


def analyze_text(text: str, feed_entries: list[FeedEntry]) -> dict:
    indicators = extract_iocs(text)
    matches_by_feed_indicator = {}
    for ioc in indicators:
        for entry in _matched_feed_entries(ioc, feed_entries):
            if entry.confidence >= 80:
                severity = "high"
            elif entry.confidence >= 50:
                severity = "medium"
            else:
                severity = "low"
            candidate = {
                "indicator_type": ioc.indicator_type,
                "indicator": ioc.value,
                "normalized": ioc.normalized,
                "source": entry.source,
                "confidence": entry.confidence,
                "severity": severity,
                "description": entry.description,
                "first_line": ioc.first_line,
                "occurrences": ioc.occurrences,
                "match_type": (
                    "exact" if entry.indicator_type == ioc.indicator_type
                    else "domain_from_url"
                ),
            }
            # Keep one representative match per feed entry.
            key = (entry.indicator_type, entry.normalized, entry.source)
            previous = matches_by_feed_indicator.get(key)
            if previous is None or candidate["match_type"] == "exact":
                matches_by_feed_indicator[key] = candidate

    matches = list(matches_by_feed_indicator.values())
    return {
        "summary": {
            "indicators_found": len(indicators),
            "unique_indicator_types": len({ioc.indicator_type for ioc in indicators}),
            "feed_entries": len(feed_entries),
            "matches": len(matches),
            "high_confidence_matches": sum(
                1 for item in matches if item["confidence"] >= 80
            ),
        },
        "indicators": [
            {
                "type": item.indicator_type,
                "value": item.value,
                "normalized": item.normalized,
                "first_line": item.first_line,
                "occurrences": item.occurrences,
            }
            for item in indicators
        ],
        "matches": matches,
        "metadata": {
            "tool": "ThreatLens",
            "mode": "offline_local_feed",
            "note": "A feed match is an investigation lead, not proof of compromise.",
        },
    }


def analyze_files(input_path: str | Path, feed_path: str | Path) -> dict:
    """Analyze a text file against a local CSV feed."""
    source = Path(input_path)
    text = source.read_text(encoding="utf-8", errors="replace")
    feed_entries = load_feed(feed_path)
    report = analyze_text(text, feed_entries)
    report["metadata"]["input_file"] = source.name
    report["metadata"]["feed_file"] = Path(feed_path).name
    return report

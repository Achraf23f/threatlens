"""Load and validate a local CSV threat-intelligence feed."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

from threatlens.ioc import infer_type, normalize_indicator


@dataclass(frozen=True)
class FeedEntry:
    indicator_type: str
    indicator: str
    normalized: str
    source: str
    confidence: int
    description: str


def load_feed(path: str | Path) -> list[FeedEntry]:
    """Load CSV columns: indicator,type,source,confidence,description."""
    entries: dict[tuple[str, str], FeedEntry] = {}
    with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or "indicator" not in reader.fieldnames:
            raise ValueError("feed CSV must contain an 'indicator' column")

        for row_number, row in enumerate(reader, start=2):
            raw = (row.get("indicator") or "").strip()
            if not raw or raw.startswith("#"):
                continue
            kind = (row.get("type") or "").strip().lower() or infer_type(raw)
            if not kind:
                raise ValueError(
                    f"cannot infer IOC type on feed row {row_number}: {raw}"
                )
            if kind == "ip":
                kind = infer_type(raw) or kind
            normalized = normalize_indicator(kind, raw)
            if not normalized:
                raise ValueError(
                    f"invalid {kind} indicator on feed row {row_number}: {raw}"
                )
            confidence_text = (row.get("confidence") or "50").strip() or "50"
            try:
                confidence = int(confidence_text)
            except ValueError as exc:
                raise ValueError(
                    f"confidence must be an integer on feed row {row_number}"
                ) from exc
            if not 0 <= confidence <= 100:
                raise ValueError(
                    f"confidence must be between 0 and 100 on feed row {row_number}"
                )
            entry = FeedEntry(
                indicator_type=kind,
                indicator=raw,
                normalized=normalized,
                source=(row.get("source") or "unspecified").strip() or "unspecified",
                confidence=confidence,
                description=(row.get("description") or "").strip(),
            )
            entries[(kind, normalized)] = entry
    return sorted(
        entries.values(),
        key=lambda item: (item.indicator_type, item.normalized),
    )

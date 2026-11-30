"""JSON, CSV, and standalone HTML report output."""

from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True)


def _safe_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula prefixes in untrusted text fields."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def to_csv(report: dict[str, Any]) -> str:
    output = io.StringIO(newline="")
    fields = [
        "indicator_type", "indicator", "normalized", "source", "confidence",
        "severity", "description", "first_line", "occurrences", "match_type",
    ]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for match in report.get("matches", []):
        writer.writerow({key: _safe_csv_cell(value) for key, value in match.items()})
    return output.getvalue()


def to_html(report: dict[str, Any]) -> str:
    summary = report.get("summary", {})
    cards = "".join(
        f'<div class="card"><span>{label}</span>'
        f'<strong>{int(summary.get(key, 0))}</strong></div>'
        for label, key in (
            ("Indicators", "indicators_found"),
            ("Feed entries", "feed_entries"),
            ("Matches", "matches"),
            ("High-confidence matches", "high_confidence_matches"),
        )
    )
    rows = []
    for item in report.get("matches", []):
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(item.get('severity', '')))}</td>"
            f"<td>{html.escape(str(item.get('indicator_type', '')))}</td>"
            f"<td><code>{html.escape(str(item.get('indicator', '')))}</code></td>"
            f"<td>{html.escape(str(item.get('source', '')))}</td>"
            f"<td>{int(item.get('confidence', 0))}%</td>"
            f"<td>{html.escape(str(item.get('description', '')))}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="6">No feed matches found.</td></tr>')

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ThreatLens report</title>
<style>
:root {{ color-scheme: dark; font-family: system-ui,sans-serif; }}
body {{ margin:0; padding:2rem; background:#101827; color:#e5edf7; }}
main {{ max-width:1100px; margin:auto; }} .muted {{ color:#9fb0c5; }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:1rem; margin:2rem 0; }}
.card {{ padding:1rem; border:1px solid #2d4058; border-radius:12px; background:#172437; }}
.card span {{ display:block; color:#9fb0c5; }} .card strong {{ display:block; font-size:1.8rem; margin-top:.4rem; }}
table {{ width:100%; border-collapse:collapse; background:#172437; }}
th,td {{ text-align:left; padding:.8rem; border-bottom:1px solid #2d4058; vertical-align:top; }}
th {{ color:#9fb0c5; }} code {{ overflow-wrap:anywhere; }}
.notice {{ margin-top:2rem; padding:1rem; border-left:4px solid #d6a64f; background:#202b39; }}
</style></head><body><main>
<h1>ThreatLens</h1><p class="muted">Offline IOC extraction and local threat-feed correlation</p>
<section class="cards">{cards}</section><h2>Feed matches</h2>
<table><thead><tr><th>Severity</th><th>Type</th><th>Indicator</th><th>Source</th><th>Confidence</th><th>Description</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<p class="notice">A feed match is an investigation lead, not proof of compromise. Validate the source, age, context, and confidence of each indicator.</p>
</main></body></html>"""


def write_reports(
    report: dict[str, Any],
    json_path: str | Path | None,
    html_path: str | Path | None,
    csv_path: str | Path | None,
) -> None:
    if json_path:
        Path(json_path).write_text(to_json(report) + "\n", encoding="utf-8")
    if html_path:
        Path(html_path).write_text(to_html(report), encoding="utf-8")
    if csv_path:
        Path(csv_path).write_text(to_csv(report), encoding="utf-8")

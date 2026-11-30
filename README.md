# ThreatLens

**Offline IOC extraction and local threat-feed correlation for defensive triage.**

ThreatLens is a Python command-line tool that extracts indicators of compromise (IOCs) from text, logs, and incident notes, then compares them with a threat-intelligence CSV feed supplied by the analyst.

It supports IPv4, IPv6, domains, HTTP(S) URLs, and MD5/SHA-1/SHA-256 hashes. Results can be exported to JSON, CSV, and a standalone HTML report.

> **Offline by design:** ThreatLens does not contact indicators, browse URLs, resolve domains, scan hosts, download feeds, or send submitted text to third parties. A match is an investigation lead, not proof of compromise.

## Features

- Extract and normalize IPv4 and IPv6 addresses.
- Extract domains and HTTP(S) URLs; URL hosts can match domain-only feed entries.
- Extract MD5, SHA-1, and SHA-256 hashes.
- Deduplicate indicators and retain first-seen line and occurrence count.
- Validate a local CSV feed and confidence values from 0 to 100.
- Correlate indicators with exact matches and URL-to-domain matches.
- Export JSON, CSV, and self-contained HTML reports.
- Include synthetic training examples and automated tests.

## Quick start

```bash
git clone https://github.com/Achraf23f/threatlens.git
cd threatlens
python -m pip install -e ".[dev]"
python -m threatlens analyze sample_data/incident.txt \
  --feed sample_data/threat_feed.csv \
  --json-out report.json \
  --html-out report.html \
  --csv-out matches.csv
```

You can also run the installed command:

```bash
threatlens analyze path/to/incident.txt --feed path/to/threat_feed.csv
```

## Feed format

The CSV file must contain an `indicator` column. The other columns are optional:

| Column | Meaning |
|---|---|
| `indicator` | IOC value (required) |
| `type` | `ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha1`, or `sha256`; inferred when omitted |
| `source` | Feed or analyst source label |
| `confidence` | Integer from 0 to 100; defaults to 50 |
| `description` | Short analyst context |

Example:

```csv
indicator,type,source,confidence,description
bad.example.org,domain,internal-lab,90,Known training indicator
203.0.113.8,ipv4,internal-lab,85,Documentation address for testing
```

Use indicators from sources you are authorized to use. The included sample data uses documentation/example values and is not a live threat feed.

## Confidence interpretation

- **High:** confidence >= 80
- **Medium:** confidence >= 50 and < 80
- **Low:** confidence < 50

This label reflects the confidence field in your supplied feed only. It is not a probability that a system is compromised and does not establish maliciousness.

## Project structure

```text
threatlens/
├── threatlens/
│   ├── __init__.py
│   ├── __main__.py
│   ├── analyzer.py
│   ├── cli.py
│   ├── feed.py
│   ├── ioc.py
│   └── reports.py
├── sample_data/
│   ├── incident.txt
│   └── threat_feed.csv
├── tests/
│   └── test_threatlens.py
├── .github/workflows/tests.yml
├── LICENSE
├── pyproject.toml
└── README.md
```

## Tests

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

## Limitations

- IOC extraction uses regex-based parsing and may not recognize every obfuscated or proprietary format.
- Feed freshness and quality depend entirely on the CSV supplied by the analyst.
- No reputation lookup, WHOIS, DNS resolution, sandboxing, or automatic blocking is performed.
- A feed match can be stale, shared, or context-dependent. Investigate before taking action.

## Roadmap

- [ ] Add STIX 2.1 JSON import.
- [ ] Add TAXII connector as an explicit opt-in integration.
- [ ] Add configurable allowlists and analyst notes.
- [ ] Add richer provenance and feed age reporting.
- [ ] Add support for selected SIEM export formats.

## License

MIT. See [LICENSE](LICENSE).

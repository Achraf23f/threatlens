import json
import tempfile
import unittest
from pathlib import Path

from threatlens.analyzer import analyze_text
from threatlens.feed import FeedEntry, load_feed
from threatlens.ioc import extract_iocs, infer_type, normalize_indicator
from threatlens.reports import to_csv, to_html, to_json


class IOCExtractionTests(unittest.TestCase):
    def test_extracts_ip_domain_url_and_hash(self):
        sha256 = "a" * 64
        text = (
            f"Contact 203.0.113.44 and visit https://Bad.Example.org/path. "
            f"Also api.example.net. Hash={sha256}"
        )
        items = extract_iocs(text)
        kinds = {item.indicator_type for item in items}
        self.assertTrue({"ipv4", "domain", "url", "sha256"}.issubset(kinds))
        self.assertIn("203.0.113.44", {item.normalized for item in items})

    def test_deduplicates_but_counts_occurrences(self):
        items = extract_iocs("bad.example.com\nbad.example.com")
        domain = next(item for item in items if item.indicator_type == "domain")
        self.assertEqual(domain.occurrences, 2)
        self.assertEqual(domain.first_line, 1)

    def test_normalizes_domain_url_and_ip(self):
        self.assertEqual(normalize_indicator("domain", "EXAMPLE.COM."), "example.com")
        self.assertEqual(
            normalize_indicator("url", "HTTPS://Example.com:443/a#frag"),
            "https://example.com/a",
        )
        self.assertEqual(normalize_indicator("ip", "2001:0db8::1"), "2001:db8::1")

    def test_rejects_invalid_indicators(self):
        self.assertIsNone(normalize_indicator("ipv4", "999.999.999.999"))
        self.assertIsNone(normalize_indicator("domain", "not a domain"))

    def test_infers_types(self):
        self.assertEqual(infer_type("203.0.113.2"), "ipv4")
        self.assertEqual(infer_type("https://example.org/a"), "url")
        self.assertEqual(infer_type("example.org"), "domain")


class FeedAndAnalysisTests(unittest.TestCase):
    def test_feed_load_and_match_url_by_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            feed_path = Path(tmp) / "feed.csv"
            feed_path.write_text(
                "indicator,type,source,confidence,description\n"
                "bad.example.org,domain,unit-test-feed,95,Known test domain\n",
                encoding="utf-8",
            )
            feed = load_feed(feed_path)
            report = analyze_text("Incident URL: https://bad.example.org/login", feed)
            self.assertEqual(report["summary"]["matches"], 1)
            self.assertEqual(report["matches"][0]["match_type"], "exact")
            self.assertEqual(report["matches"][0]["severity"], "high")

    def test_feed_rejects_bad_confidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            feed_path = Path(tmp) / "feed.csv"
            feed_path.write_text(
                "indicator,type,source,confidence,description\n"
                "203.0.113.8,ipv4,test,120,bad confidence\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_feed(feed_path)

    def test_report_formats_and_csv_formula_safety(self):
        entry = FeedEntry("ipv4", "203.0.113.8", "203.0.113.8", "test", 90, "<script>")
        report = analyze_text("Source 203.0.113.8", [entry])
        self.assertEqual(json.loads(to_json(report))["summary"]["matches"], 1)
        self.assertIn("indicator_type", to_csv(report))
        formula_entry = FeedEntry(
            "ipv4", "203.0.113.8", "203.0.113.8",
            '=HYPERLINK("x")', 90, "test",
        )
        self.assertIn("'=HYPERLINK", to_csv(analyze_text("203.0.113.8", [formula_entry])))
        self.assertNotIn("<script>", to_html(report))


if __name__ == "__main__":
    unittest.main()

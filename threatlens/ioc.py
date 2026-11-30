"""Indicator extraction and normalization helpers.

ThreatLens is intentionally offline: this module only parses supplied text and
never contacts indicators, hosts, or third-party services.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit


@dataclass(frozen=True)
class IOC:
    """An extracted indicator and basic occurrence context."""

    indicator_type: str
    value: str
    normalized: str
    first_line: int
    occurrences: int = 1


@dataclass
class _Occurrence:
    indicator_type: str
    value: str
    normalized: str
    line_number: int


_HASH_PATTERNS = (
    ("sha256", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")),
    ("sha1", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")),
    ("md5", re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")),
)
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?![0-9A-Fa-f:])"
)
_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}\.?"
)
_TRAILING_URL_CHARS = ".,;:!?]}'\""


def _trim_url_candidate(candidate: str) -> str:
    """Remove punctuation commonly attached to URLs in prose."""
    value = candidate.rstrip(_TRAILING_URL_CHARS)
    while value.endswith(")") and value.count(")") > value.count("("):
        value = value[:-1]
    return value


def normalize_domain(value: str) -> str | None:
    """Return a lowercase IDNA domain, or None when it is not valid."""
    candidate = value.strip().rstrip(".").lower()
    if not candidate or ":" in candidate or len(candidate) > 253:
        return None
    try:
        ascii_domain = candidate.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or not re.fullmatch(r"[a-z0-9-]+", label)
        for label in labels
    ):
        return None
    if not re.fullmatch(r"[a-z]{2,63}", labels[-1]):
        return None
    return ascii_domain


def normalize_indicator(indicator_type: str, value: str) -> str | None:
    """Normalize a known IOC type for stable comparisons."""
    kind = indicator_type.strip().lower()
    raw = value.strip()
    if kind in {"ipv4", "ipv6", "ip"}:
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            return None
        if kind != "ip" and address.version != int(kind[-1]):
            return None
        return str(address)
    if kind == "domain":
        return normalize_domain(raw)
    if kind == "url":
        candidate = _trim_url_candidate(raw)
        try:
            parts = urlsplit(candidate)
            if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
                return None
            host = parts.hostname
            try:
                host = str(ipaddress.ip_address(host))
            except ValueError:
                host = normalize_domain(host)
                if host is None:
                    return None
            if parts.username or parts.password:
                return None
            port = parts.port
            netloc = f"[{host}]" if ":" in host else host
            if port and not (
                (parts.scheme.lower() == "http" and port == 80)
                or (parts.scheme.lower() == "https" and port == 443)
            ):
                netloc = f"{netloc}:{port}"
            return urlunsplit(
                (parts.scheme.lower(), netloc, parts.path or "/", parts.query, "")
            )
        except (ValueError, UnicodeError):
            return None
    if kind in {"md5", "sha1", "sha256"}:
        expected = {"md5": 32, "sha1": 40, "sha256": 64}[kind]
        if len(raw) != expected or not re.fullmatch(r"[0-9a-fA-F]+", raw):
            return None
        return raw.lower()
    return None


def infer_type(value: str) -> str | None:
    """Infer the IOC type of one feed value."""
    raw = value.strip()
    if raw.lower().startswith(("http://", "https://")):
        return "url" if normalize_indicator("url", raw) else None
    for kind in ("sha256", "sha1", "md5"):
        if normalize_indicator(kind, raw):
            return kind
    try:
        address = ipaddress.ip_address(raw)
        return f"ipv{address.version}"
    except ValueError:
        pass
    return "domain" if normalize_domain(raw) else None


def extract_iocs(text: str) -> list[IOC]:
    """Extract IPv4/IPv6 addresses, URLs, domains, and file hashes from text."""
    occurrences: list[_Occurrence] = []
    lines = text.splitlines() or [text]

    for line_number, line in enumerate(lines, start=1):
        for match in _URL_RE.finditer(line):
            candidate = _trim_url_candidate(match.group(0))
            normalized = normalize_indicator("url", candidate)
            if normalized:
                occurrences.append(
                    _Occurrence("url", candidate, normalized, line_number)
                )

        for kind, pattern in _HASH_PATTERNS:
            for match in pattern.finditer(line):
                normalized = normalize_indicator(kind, match.group(0))
                if normalized:
                    occurrences.append(
                        _Occurrence(kind, match.group(0), normalized, line_number)
                    )

        for pattern in (_IPV4_RE, _IPV6_RE):
            for match in pattern.finditer(line):
                raw = match.group(0)
                try:
                    address = ipaddress.ip_address(raw)
                except ValueError:
                    continue
                kind = f"ipv{address.version}"
                occurrences.append(
                    _Occurrence(kind, raw, str(address), line_number)
                )

        # A domain in a URL is also retained as a domain IOC, allowing a
        # domain-only feed entry to match a URL found in the incident text.
        for match in _DOMAIN_RE.finditer(line):
            raw = match.group(0)
            normalized = normalize_domain(raw)
            if normalized:
                occurrences.append(
                    _Occurrence("domain", raw, normalized, line_number)
                )

    grouped: dict[tuple[str, str], list[_Occurrence]] = defaultdict(list)
    for item in occurrences:
        grouped[(item.indicator_type, item.normalized)].append(item)

    results = []
    for (kind, normalized), items in sorted(grouped.items()):
        first = min(items, key=lambda item: item.line_number)
        results.append(
            IOC(kind, first.value, normalized, first.line_number, len(items))
        )
    return results

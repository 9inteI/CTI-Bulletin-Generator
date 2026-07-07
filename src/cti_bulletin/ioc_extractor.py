"""Regex-based IOC extraction.

Handles the defanging conventions common in threat-intel reporting
(hxxp://, evil[.]com, 1.2.3[.]4) by refanging the text before matching.
Domains are filtered against a small allowlist of benign infrastructure
(the feeds themselves, social networks, URL parts) to cut noise.
"""

from __future__ import annotations

import ipaddress
import re

from .models import IOCSet

_REFANG = [
    (re.compile(r"\bhxxps?", re.IGNORECASE), lambda m: m.group(0).lower().replace("xx", "tt")),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", re.IGNORECASE), lambda m: "."),
    (re.compile(r"\[:\]"), lambda m: ":"),
    (re.compile(r"\[@\]|\[at\]", re.IGNORECASE), lambda m: "@"),
]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Broad candidate match (covers :: compression); ipaddress validates strictly.
IPV6_RE = re.compile(r"(?<![\w:.])[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]+(?![\w:])")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>)\]}]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.IGNORECASE
)
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# Benign domains that appear constantly in feed articles but are not IOCs.
BENIGN_DOMAINS = {
    "cisa.gov",
    "thehackernews.com",
    "bleepingcomputer.com",
    "feedburner.com",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "facebook.com",
    "youtube.com",
    "github.com",
    "google.com",
    "microsoft.com",
    "mitre.org",
    "nist.gov",
    "w3.org",
}

# TLD-lookalikes that produce false positive "domains" (file names, versions).
_NON_DOMAIN_SUFFIXES = {
    "exe", "dll", "zip", "rar", "doc", "docx", "xls", "xlsx", "pdf",
    "js", "vbs", "ps1", "bat", "py", "php", "asp", "aspx", "html", "htm",
    "txt", "log", "json", "xml", "yaml", "yml", "png", "jpg", "gif",
}


def refang(text: str) -> str:
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def _valid_ipv4(candidate: str) -> bool:
    try:
        ipaddress.IPv4Address(candidate)
    except ValueError:
        return False
    return not candidate.startswith(("0.", "255."))


def _valid_ipv6(candidate: str) -> bool:
    if not re.search(r"[0-9a-fA-F]", candidate):
        return False
    try:
        ipaddress.IPv6Address(candidate)
        return True
    except ValueError:
        return False


def _base_domain(domain: str) -> str:
    parts = domain.lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def _valid_domain(candidate: str, urls: list[str]) -> bool:
    lower = candidate.lower()
    if lower.split(".")[-1] in _NON_DOMAIN_SUFFIXES:
        return False
    if _base_domain(lower) in BENIGN_DOMAINS:
        return False
    # Skip pure-numeric "domains" (already matched as IPs).
    if IPV4_RE.fullmatch(candidate):
        return False
    # Skip domains that only occur inside an extracted URL.
    if any(lower in url.lower() for url in urls):
        return False
    return True


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out = []
    for v in values:
        key = v.lower()
        if key not in seen:
            seen.add(key)
            out.append(v)
    return out


def extract_iocs(text: str) -> IOCSet:
    """Extract all supported IOC types from free text (refanged first)."""
    text = refang(text)

    urls = _dedupe(URL_RE.findall(text))
    sha256 = _dedupe(SHA256_RE.findall(text))
    sha1 = [h for h in _dedupe(SHA1_RE.findall(text)) if not any(h in s for s in sha256)]
    md5 = [
        h
        for h in _dedupe(MD5_RE.findall(text))
        if not any(h in s for s in sha256 + sha1)
    ]

    return IOCSet(
        ipv4=[ip for ip in _dedupe(IPV4_RE.findall(text)) if _valid_ipv4(ip)],
        ipv6=[ip for ip in _dedupe(IPV6_RE.findall(text)) if _valid_ipv6(ip)],
        domains=[d for d in _dedupe(DOMAIN_RE.findall(text)) if _valid_domain(d, urls)],
        urls=urls,
        md5=md5,
        sha1=sha1,
        sha256=sha256,
        cves=_dedupe([c.upper() for c in CVE_RE.findall(text)]),
    )

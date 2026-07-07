"""Data models shared across the pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Article:
    source: str
    title: str
    link: str
    published: datetime
    summary: str = ""

    def text(self) -> str:
        """All searchable text of the article (title + summary)."""
        return f"{self.title}\n{self.summary}"


@dataclass
class IOCSet:
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    md5: list[str] = field(default_factory=list)
    sha1: list[str] = field(default_factory=list)
    sha256: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)

    def is_empty(self) -> bool:
        return not any(vars(self).values())

    def merge(self, other: "IOCSet") -> None:
        for kind, values in vars(other).items():
            current = getattr(self, kind)
            for v in values:
                if v not in current:
                    current.append(v)

    def to_dict(self) -> dict[str, list[str]]:
        return {k: v for k, v in vars(self).items() if v}


@dataclass
class EnrichedArticle:
    article: Article
    iocs: IOCSet
    attack_techniques: list[dict] = field(default_factory=list)

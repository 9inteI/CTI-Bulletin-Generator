"""Feed collection: fetch RSS/Atom feeds, parse, deduplicate and time-filter."""

from __future__ import annotations

import logging
import re
from calendar import timegm
from datetime import datetime, timedelta, timezone

import feedparser
import httpx

from .config import Config, Feed
from .models import Article

log = logging.getLogger(__name__)

_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(text: str) -> str:
    return _TAG_RE.sub(" ", text or "").strip()


def _entry_published(entry) -> datetime | None:
    for attr in ("published_parsed", "updated_parsed"):
        parsed = getattr(entry, attr, None)
        if parsed:
            return datetime.fromtimestamp(timegm(parsed), tz=timezone.utc)
    return None


def fetch_feed(feed: Feed, client: httpx.Client) -> list[Article]:
    """Fetch one feed and return its entries as Articles."""
    try:
        resp = client.get(feed.url, follow_redirects=True)
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        log.warning("Feed '%s' failed: %s", feed.name, exc)
        return []

    parsed = feedparser.parse(resp.content)
    articles = []
    for entry in parsed.entries:
        published = _entry_published(entry)
        if published is None:
            continue
        articles.append(
            Article(
                source=feed.name,
                title=_strip_html(entry.get("title", "(untitled)")),
                link=entry.get("link", ""),
                published=published,
                summary=_strip_html(entry.get("summary", "")),
            )
        )
    return articles


def deduplicate(articles: list[Article]) -> list[Article]:
    """Drop duplicates by link, then by normalized title (cross-feed dupes)."""
    seen_links: set[str] = set()
    seen_titles: set[str] = set()
    unique = []
    for a in articles:
        title_key = re.sub(r"\W+", " ", a.title.lower()).strip()
        if a.link and a.link in seen_links:
            continue
        if title_key and title_key in seen_titles:
            continue
        seen_links.add(a.link)
        seen_titles.add(title_key)
        unique.append(a)
    return unique


def filter_recent(articles: list[Article], lookback_hours: int) -> list[Article]:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
    return [a for a in articles if a.published >= cutoff]


def collect_articles(config: Config) -> list[Article]:
    """Full collection step: fetch all feeds, dedupe, keep last N hours."""
    articles: list[Article] = []
    with httpx.Client(
        timeout=config.http_timeout, headers={"User-Agent": config.user_agent}
    ) as client:
        for feed in config.feeds:
            fetched = fetch_feed(feed, client)
            log.info("Feed '%s': %d entries", feed.name, len(fetched))
            articles.extend(fetched)

    articles = filter_recent(deduplicate(articles), config.lookback_hours)
    articles.sort(key=lambda a: a.published, reverse=True)
    return articles

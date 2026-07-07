"""Command-line interface.

    cti-bulletin                  # full run (feeds -> IOCs -> ATT&CK -> LLM -> output/)
    cti-bulletin --dry-run        # everything except the LLM; prints parsed data
    cti-bulletin --config my.yaml --lookback 48
"""

from __future__ import annotations

import argparse
import json
import logging
import sys

from .bulletin import enrich, aggregate_iocs, generate_bulletin, write_outputs
from .config import load_config
from .feeds import collect_articles
from .llm import LLMError, build_llm_client
from .models import EnrichedArticle


def _print_dry_run(items: list[EnrichedArticle]) -> None:
    print(f"\n=== DRY RUN — {len(items)} articles collected (LLM skipped) ===\n")
    for i, item in enumerate(items, 1):
        a = item.article
        print(f"[{i}] {a.title}")
        print(f"    source:    {a.source}")
        print(f"    published: {a.published:%Y-%m-%d %H:%M UTC}")
        print(f"    link:      {a.link}")
        if item.attack_techniques:
            techs = ", ".join(f"{t['id']} ({t['name']})" for t in item.attack_techniques)
            print(f"    ATT&CK:    {techs}")
        if not item.iocs.is_empty():
            print(f"    IOCs:      {json.dumps(item.iocs.to_dict())}")
        print()

    total = aggregate_iocs(items)
    print("=== Aggregated IOCs ===")
    print(json.dumps(total.to_dict(), indent=2) if not total.is_empty() else "(none)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cti-bulletin",
        description="Generate a daily threat intelligence bulletin from open RSS/Atom feeds.",
    )
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Skip the LLM: print collected articles, IOCs and ATT&CK mappings",
    )
    parser.add_argument("--lookback", type=int, help="Override lookback window (hours)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Debug logging")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )

    config = load_config(args.config)
    if args.lookback:
        config.lookback_hours = args.lookback

    articles = collect_articles(config)
    if not articles:
        print("No articles found in the lookback window — nothing to do.", file=sys.stderr)
        return 1

    items = enrich(articles)

    if args.dry_run:
        _print_dry_run(items)
        return 0

    try:
        llm = build_llm_client(config.llm)
        bulletin_md = generate_bulletin(items, config, llm)
    except LLMError as exc:
        print(f"LLM generation failed: {exc}", file=sys.stderr)
        print("Tip: use --dry-run to inspect parsed data without an LLM.", file=sys.stderr)
        return 2

    md_path, html_path = write_outputs(bulletin_md, config)
    print(f"Bulletin written:\n  {md_path}\n  {html_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

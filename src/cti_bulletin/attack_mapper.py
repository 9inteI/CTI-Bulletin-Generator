"""Keyword-based MITRE ATT&CK technique mapping.

Best-effort detection: matches a curated keyword table (data/attack_keywords.json)
against article text. This is a heuristic signal for analysts, not a
substitute for proper TTP analysis.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources


@lru_cache(maxsize=1)
def load_keyword_table() -> dict[str, dict]:
    raw = resources.files("cti_bulletin.data").joinpath("attack_keywords.json").read_text("utf-8")
    table = json.loads(raw)
    table.pop("_comment", None)
    return table


def map_techniques(text: str) -> list[dict]:
    """Return unique ATT&CK techniques whose keywords appear in the text.

    Each result: {"id", "name", "tactic", "matched_keywords": [...]},
    sorted by technique ID.
    """
    lower = text.lower()
    found: dict[str, dict] = {}
    for keyword, technique in load_keyword_table().items():
        if re.search(rf"(?<![\w-]){re.escape(keyword)}(?![\w-])", lower):
            entry = found.setdefault(
                technique["id"], {**technique, "matched_keywords": []}
            )
            entry["matched_keywords"].append(keyword)
    return sorted(found.values(), key=lambda t: t["id"])

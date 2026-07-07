"""Configuration loading for cti-bulletin-generator.

Secrets (API keys) are never stored in config.yaml — they come from the
environment: OPENAI_API_KEY for OpenAI. The active LLM provider can be
switched without editing the file via CTI_LLM_PROVIDER=openai|ollama.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Feed:
    name: str
    url: str


@dataclass
class LLMConfig:
    provider: str = "openai"
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str = "https://api.openai.com/v1"
    ollama_model: str = "llama3.1"
    ollama_base_url: str = "http://localhost:11434"


@dataclass
class Config:
    feeds: list[Feed] = field(default_factory=list)
    lookback_hours: int = 24
    http_timeout: float = 20.0
    user_agent: str = "cti-bulletin-generator"
    llm: LLMConfig = field(default_factory=LLMConfig)
    output_dir: Path = Path("output")


def load_config(path: str | Path = "config.yaml") -> Config:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}

    llm_raw = raw.get("llm", {})
    openai_raw = llm_raw.get("openai", {})
    ollama_raw = llm_raw.get("ollama", {})
    llm = LLMConfig(
        provider=os.environ.get("CTI_LLM_PROVIDER", llm_raw.get("provider", "openai")).lower(),
        openai_model=openai_raw.get("model", "gpt-4o-mini"),
        openai_base_url=os.environ.get(
            "OPENAI_BASE_URL", openai_raw.get("base_url", "https://api.openai.com/v1")
        ),
        ollama_model=os.environ.get("OLLAMA_MODEL", ollama_raw.get("model", "llama3.1")),
        ollama_base_url=os.environ.get(
            "OLLAMA_BASE_URL", ollama_raw.get("base_url", "http://localhost:11434")
        ),
    )

    http_raw = raw.get("http", {})
    return Config(
        feeds=[Feed(name=f["name"], url=f["url"]) for f in raw.get("feeds", [])],
        lookback_hours=int(raw.get("lookback_hours", 24)),
        http_timeout=float(http_raw.get("timeout_seconds", 20)),
        user_agent=http_raw.get("user_agent", "cti-bulletin-generator"),
        llm=llm,
        output_dir=Path(raw.get("output_dir", "output")),
    )

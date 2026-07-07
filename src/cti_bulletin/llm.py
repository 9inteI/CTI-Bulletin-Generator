"""LLM abstraction layer: OpenAI-compatible API or local Ollama.

Provider selection order:
  1. CTI_LLM_PROVIDER env var ("openai" | "ollama")
  2. llm.provider in config.yaml
If the OpenAI provider is selected but OPENAI_API_KEY is not set, we fall
back to Ollama automatically so the tool still works fully offline.

API keys are ONLY read from the environment — never from config files.
"""

from __future__ import annotations

import logging
import os
from abc import ABC, abstractmethod

import httpx

from .config import LLMConfig

log = logging.getLogger(__name__)


class LLMError(RuntimeError):
    """Raised when the LLM backend cannot produce a completion."""


class LLMClient(ABC):
    name: str

    @abstractmethod
    def complete(self, system_prompt: str, user_prompt: str) -> str:
        """Return the model's text completion for the given prompts."""


class OpenAIClient(LLMClient):
    name = "openai"

    def __init__(self, model: str, base_url: str, api_key: str, timeout: float = 120.0):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.timeout = timeout

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
        }
        try:
            resp = httpx.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers={"Authorization": f"Bearer {self._api_key}"},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
        except (httpx.HTTPError, KeyError, IndexError) as exc:
            raise LLMError(f"OpenAI completion failed: {exc}") from exc


class OllamaClient(LLMClient):
    name = "ollama"

    def __init__(self, model: str, base_url: str, timeout: float = 300.0):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        payload = {
            "model": self.model,
            "system": system_prompt,
            "prompt": user_prompt,
            "stream": False,
            "options": {"temperature": 0.2},
        }
        try:
            resp = httpx.post(f"{self.base_url}/api/generate", json=payload, timeout=self.timeout)
            resp.raise_for_status()
            return resp.json()["response"]
        except (httpx.HTTPError, KeyError) as exc:
            raise LLMError(f"Ollama completion failed: {exc}") from exc


def build_llm_client(cfg: LLMConfig) -> LLMClient:
    """Instantiate the configured provider, falling back to Ollama if the
    OpenAI key is missing."""
    provider = cfg.provider
    if provider == "openai":
        api_key = os.environ.get("OPENAI_API_KEY", "")
        if not api_key:
            log.warning("OPENAI_API_KEY not set — falling back to local Ollama (%s)", cfg.ollama_model)
            provider = "ollama"
        else:
            return OpenAIClient(cfg.openai_model, cfg.openai_base_url, api_key)

    if provider == "ollama":
        return OllamaClient(cfg.ollama_model, cfg.ollama_base_url)

    raise LLMError(f"Unknown LLM provider: {cfg.provider!r} (expected 'openai' or 'ollama')")

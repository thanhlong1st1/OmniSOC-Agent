"""Model provider factory: Bedrock, Anthropic, OpenAI-compatible, vLLM, LiteLLM, Ollama, Demo.

Includes round-robin key rotation for OpenAI-compatible providers when fallback chain is configured.
"""

import itertools
import logging
import threading
from typing import Any

log = logging.getLogger("autopilot.providers")

_key_cycle: itertools.cycle | None = None
_key_lock = threading.Lock()


def _init_key_pool():
    """Load all API keys (primary + fallback chain) for round-robin rotation."""
    global _key_cycle
    try:
        from ..db import SessionLocal
        from ..settings_store import all_settings
        db = SessionLocal()
        s = all_settings(db, masked=False)
        db.close()

        model = s.get("model", {})
        fb = s.get("model_fallback", {})
        keys = []

        if model.get("api_key"):
            keys.append(model["api_key"])

        if fb.get("enabled") and fb.get("chain"):
            for entry in fb["chain"]:
                k = entry.get("api_key", "")
                if k and k not in keys:
                    keys.append(k)

        if len(keys) > 1:
            _key_cycle = itertools.cycle(keys)
            log.info("Round-robin key pool: %d keys loaded", len(keys))
        else:
            _key_cycle = None
    except Exception as e:
        log.warning("Could not init key pool: %s", e)
        _key_cycle = None


def _next_key(default: str) -> str:
    """Return the next API key from the round-robin pool, or the default."""
    global _key_cycle
    with _key_lock:
        if _key_cycle is None:
            _init_key_pool()
        if _key_cycle is not None:
            return next(_key_cycle)
    return default


def build_model(settings: dict, override: dict | None = None):
    cfg = dict(settings)
    if override:
        # When provider changes, clear inherited base_url unless override sets one
        if override.get("provider") and override["provider"] != cfg.get("provider"):
            if "base_url" not in override:
                cfg.pop("base_url", None)
        cfg.update({k: v for k, v in override.items() if v is not None})
    provider = (cfg.get("provider") or "bedrock").lower()
    model_id = cfg.get("model_id") or ""
    temperature = cfg.get("temperature")
    max_tokens = int(cfg.get("max_tokens") or 4096)
    api_key = cfg.get("api_key") or ""
    base_url = (cfg.get("base_url") or "").rstrip("/")

    if provider == "bedrock":
        from strands.models import BedrockModel

        kwargs: dict[str, Any] = {"model_id": model_id or "global.anthropic.claude-sonnet-5",
                                  "region_name": cfg.get("region") or "us-east-1", "max_tokens": max_tokens}
        if temperature is not None:
            kwargs["temperature"] = float(temperature)
        if cfg.get("guardrail_id"):
            kwargs.update(guardrail_id=cfg["guardrail_id"], guardrail_version=cfg.get("guardrail_version") or "DRAFT",
                          guardrail_trace="enabled")
        return BedrockModel(**kwargs)

    params: dict[str, Any] = {"max_tokens": max_tokens}
    if temperature is not None:
        params["temperature"] = float(temperature)

    if provider == "anthropic":
        from strands.models.anthropic import AnthropicModel

        return AnthropicModel(client_args={"api_key": api_key}, model_id=model_id or "claude-sonnet-5",
                              max_tokens=max_tokens, params={k: v for k, v in params.items() if k != "max_tokens"})

    if provider in {"openai", "vllm", "nvidia_nim"}:
        from strands.models.openai import OpenAIModel

        # Round-robin key rotation for openai provider
        effective_key = _next_key(api_key) if provider == "openai" and base_url else api_key

        client_args: dict[str, Any] = {"api_key": effective_key or "EMPTY"}
        if base_url:
            client_args["base_url"] = base_url
        elif provider == "vllm":
            client_args["base_url"] = "http://vllm:8000/v1"
        elif provider == "nvidia_nim":
            client_args["base_url"] = "https://integrate.api.nvidia.com/v1"
        return OpenAIModel(client_args=client_args,
                           model_id=model_id or {"vllm": "Qwen/Qwen3-32B", "nvidia_nim": "nvidia/nemotron-3-super-120b-a12b"}.get(
                               provider, "gpt-5.4"),
                           params=params)

    if provider == "litellm":
        from strands.models.litellm import LiteLLMModel

        client_args = {}
        if api_key:
            client_args["api_key"] = api_key
        if base_url:
            client_args["api_base"] = base_url
        return LiteLLMModel(client_args=client_args, model_id=model_id or "openai/gpt-5.4", params=params)

    if provider == "ollama":
        from strands.models.ollama import OllamaModel

        kwargs = {"model_id": model_id or "qwen3:32b", "max_tokens": max_tokens,
                  "options": {"num_ctx": int(cfg.get("context_window") or 32768)}}
        if temperature is not None:
            kwargs["temperature"] = float(temperature)
        return OllamaModel(base_url or "http://ollama:11434", **kwargs)

    if provider == "demo":
        import os

        from .demo_model import DemoModel

        lo, _, hi = os.getenv("AUTOPILOT_DEMO_LATENCY_MS", "350,1100").partition(",")
        return DemoModel(model_id=model_id or "autopilot-demo-1",
                         latency=(int(lo) / 1000, int(hi or lo) / 1000))

    raise ValueError(f"Unknown model provider '{provider}'")

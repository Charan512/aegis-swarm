from __future__ import annotations

import logging
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

logger = logging.getLogger("aegis.llm")

REQUEST_TIMEOUT = int(os.getenv("LLM_TIMEOUT", "60"))


class LLMUnavailable(RuntimeError):
    """Raised when no usable LLM provider/model is available."""


def _clean(env_name: str) -> str:
    val = os.getenv(env_name, "").strip()
    if not val or val.lower().startswith(("paste_", "your_", "optional_")):
        return ""
    return val


def _infer_model_from_key(api_key: str) -> str:
    if api_key.startswith("AIza"):
        return "gemini/gemini-2.5-flash"
    if api_key.startswith("sk-ant-"):
        return "anthropic/claude-3-5-sonnet-latest"
    if api_key.startswith("gsk_"):
        return "groq/openai/gpt-oss-120b"
    return "openai/gpt-4o-mini"


def _configured_targets() -> list[tuple[str, str | None, str | None]]:
    """Return ordered list of (model, api_key, api_base) tuples."""
    targets: list[tuple[str, str | None, str | None]] = []

    llm_key = _clean("LLM_API_KEY")
    llm_model = os.getenv("LLM_MODEL", "").strip()
    llm_base = os.getenv("LLM_API_BASE", "").strip() or None

    if llm_key or llm_model or llm_base:
        model = llm_model or (_infer_model_from_key(llm_key) if llm_key else "ollama/llama3.2")
        targets.append((model, llm_key or None, llm_base))

    for fallback in (m.strip() for m in os.getenv("LLM_FALLBACK_MODELS", "").split(",") if m.strip()):
        targets.append((fallback, llm_key or None, llm_base))

    # Backward-compatible support for provider-specific env vars if set
    if not targets:
        if key := _clean("GEMINI_API_KEY"):
            targets.append(("gemini/gemini-2.5-flash", key, None))
        if key := _clean("OPENAI_API_KEY"):
            targets.append(("openai/gpt-4o-mini", key, None))
        if key := _clean("ANTHROPIC_API_KEY"):
            targets.append(("anthropic/claude-3-5-sonnet-latest", key, None))
        if key := _clean("GROQ_API_KEY"):
            targets.append(("groq/openai/gpt-oss-120b", key, None))
        if base := os.getenv("OLLAMA_API_BASE", "").strip():
            targets.append((os.getenv("OLLAMA_MODEL", "ollama/llama3.2").strip(), None, base))

    return list(dict.fromkeys(targets))


def is_configured() -> bool:
    return bool(_configured_targets())


def _call_litellm(model: str, prompt: str, api_key: str | None = None, api_base: str | None = None) -> str:
    try:
        import litellm
    except ImportError as exc:
        raise LLMUnavailable("litellm package is not installed") from exc

    litellm.suppress_debug_info = True
    kwargs: dict = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "timeout": REQUEST_TIMEOUT,
    }
    if api_key:
        kwargs["api_key"] = api_key
    if api_base:
        kwargs["api_base"] = api_base

    response = litellm.completion(**kwargs)
    text = response.choices[0].message.content
    if not text:
        raise RuntimeError(f"Model {model} returned an empty response")
    return text


def ask_llm(prompt: str) -> str:
    """Query the configured LiteLLM model (auto-detected from LLM_API_KEY or explicit LLM_MODEL)."""
    targets = _configured_targets()
    if not targets:
        raise LLMUnavailable("No LLM configured. Set LLM_API_KEY in backend/.env.")

    errors: list[str] = []
    for model, api_key, api_base in targets:
        try:
            text = _call_litellm(model, prompt, api_key=api_key, api_base=api_base)
            logger.info("provider: %s", model)
            return text
        except Exception as exc:  # noqa: BLE001 - try next configured fallback
            err = f"{model}: {type(exc).__name__}: {str(exc)[:160]}"
            errors.append(err)
            logger.warning("LLM call failed (%s)", err)

    raise LLMUnavailable("All configured LLM providers failed: " + " | ".join(errors))

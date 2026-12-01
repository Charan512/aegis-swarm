import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

pytest.importorskip("dotenv")
import llm_client  # noqa: E402


def _clear_llm_env(monkeypatch):
    for key in (
        "LLM_API_KEY", "LLM_MODEL", "LLM_API_BASE", "LLM_FALLBACK_MODELS",
        "GEMINI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GROQ_API_KEY",
        "OLLAMA_API_BASE", "OLLAMA_MODEL",
    ):
        monkeypatch.delenv(key, raising=False)


def test_infers_provider_from_single_llm_api_key(monkeypatch):
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("LLM_API_KEY", "AIzaSyDummyGeminiKey1234567890")
    assert llm_client._configured_targets()[0][0] == "gemini/gemini-2.5-flash"

    monkeypatch.setenv("LLM_API_KEY", "sk-ant-api03-dummy")
    assert llm_client._configured_targets()[0][0] == "anthropic/claude-3-5-sonnet-latest"

    monkeypatch.setenv("LLM_API_KEY", "gsk_dummyGroqKey")
    assert llm_client._configured_targets()[0][0] == "groq/openai/gpt-oss-120b"

    monkeypatch.setenv("LLM_API_KEY", "sk-proj-dummyOpenAIKey")
    assert llm_client._configured_targets()[0][0] == "openai/gpt-4o-mini"


def test_explicit_llm_model_and_fallbacks(monkeypatch):
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("LLM_API_KEY", "sk-test")
    monkeypatch.setenv("LLM_MODEL", "anthropic/claude-3-5-sonnet-latest")
    monkeypatch.setenv("LLM_FALLBACK_MODELS", "openai/gpt-4o-mini, ollama/llama3.2")

    models = [t[0] for t in llm_client._configured_targets()]
    assert models == [
        "anthropic/claude-3-5-sonnet-latest",
        "openai/gpt-4o-mini",
        "ollama/llama3.2",
    ]


def test_ask_llm_falls_back_across_providers(monkeypatch):
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("LLM_API_KEY", "sk-test")
    monkeypatch.setenv("LLM_MODEL", "openai/gpt-4o-mini")
    monkeypatch.setenv("LLM_FALLBACK_MODELS", "ollama/llama3.2")

    calls = []

    def fake_call(model: str, prompt: str, api_key=None, api_base=None) -> str:
        calls.append((model, api_key))
        if model == "openai/gpt-4o-mini":
            raise RuntimeError("rate limit")
        return "ok-from-ollama"

    monkeypatch.setattr(llm_client, "_call_litellm", fake_call)
    assert llm_client.ask_llm("hello") == "ok-from-ollama"
    assert calls == [("openai/gpt-4o-mini", "sk-test"), ("ollama/llama3.2", "sk-test")]


def test_ask_llm_raises_when_unconfigured(monkeypatch):
    _clear_llm_env(monkeypatch)
    with pytest.raises(llm_client.LLMUnavailable):
        llm_client.ask_llm("hello")

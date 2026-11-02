import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import google.generativeai as genai
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

logger = logging.getLogger("aegis.gemini")

API_KEY = os.getenv("GEMINI_API_KEY", "")
PRIMARY_MODEL = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
# llama-3.3-70b-versatile has been retired on Groq; gpt-oss-120b is the closest live general model
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
GROQ_FALLBACK_MODELS = ("openai/gpt-oss-120b", "openai/gpt-oss-20b")
GROQ_REASONING_EFFORT = os.getenv("GROQ_REASONING_EFFORT", "low")  # only sent to gpt-oss models
PROBE_TIMEOUT = 10
REQUEST_TIMEOUT = 60
GROQ_TIMEOUT = 30
RATE_LIMIT_MAX_WAIT = 65  # seconds; free tier allows ~5 requests/minute per model


class GeminiUnavailable(RuntimeError):
    """Raised when no usable API key/model is available."""


def is_configured() -> bool:
    key = API_KEY.strip()
    return bool(key) and not key.lower().startswith(("paste_", "your_"))


def groq_configured() -> bool:
    key = GROQ_API_KEY.strip()
    return bool(key) and not key.lower().startswith(("paste_", "your_"))


if is_configured():
    genai.configure(api_key=API_KEY)

_working_model: str | None = None
_lock = threading.Lock()


def _is_model_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return any(s in msg for s in ("404", "not found", "no longer available", "not supported"))


def _rate_limit_delay(exc: Exception) -> float | None:
    """Seconds Gemini asked us to wait if this is a 429/quota error, else None."""
    msg = str(exc)
    if "429" not in msg and "quota" not in msg.lower():
        return None
    m = re.search(r"retry in ([\d.]+)s", msg, re.I) or re.search(r"retry_delay\s*\{\s*seconds:\s*(\d+)", msg)
    return float(m.group(1)) if m else 30.0


def _discover_flash_models() -> list[str]:
    """Stable Flash models the API currently lists, newest first (retired models drop off the list)."""
    try:
        names = [m.name for m in genai.list_models() if "generateContent" in m.supported_generation_methods]
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not list Gemini models: %s", exc)
        return []
    versioned = []
    for n in names:
        m = re.fullmatch(r"models/(gemini-(\d+(?:\.\d+)*)-flash)", n)
        if m:
            versioned.append((tuple(int(x) for x in m.group(2).split(".")), m.group(1)))
    return [name for _, name in sorted(versioned, reverse=True)]


def _probe(name: str) -> bool:
    # A listed model is not necessarily healthy: some newest models 504, retired ones 404.
    try:
        genai.GenerativeModel(name).generate_content(
            "Reply with the single word: ok", request_options={"timeout": PROBE_TIMEOUT}
        )
        return True
    except Exception as exc:  # noqa: BLE001
        return _rate_limit_delay(exc) is not None  # over quota still means the model exists and answers


def _pick_model() -> str:
    candidates = list(dict.fromkeys([PRIMARY_MODEL, *_discover_flash_models()]))
    with ThreadPoolExecutor(max_workers=len(candidates)) as pool:
        healthy = list(pool.map(_probe, candidates))
    for name, ok in zip(candidates, healthy):
        if ok:
            if name != PRIMARY_MODEL:
                logger.warning("Model %s unavailable; using %s instead", PRIMARY_MODEL, name)
            return name
    raise GeminiUnavailable(f"No Gemini model responded (tried: {', '.join(candidates)})")


def _ask_gemini_only(prompt: str) -> str:
    global _working_model
    if not is_configured():
        raise GeminiUnavailable("GEMINI_API_KEY is not set in backend/.env")

    repicked = waited = False
    while True:
        with _lock:
            if _working_model is None:
                _working_model = _pick_model()
            model_name = _working_model
        try:
            response = genai.GenerativeModel(model_name).generate_content(
                prompt, request_options={"timeout": REQUEST_TIMEOUT}
            )
            return response.text
        except Exception as exc:  # noqa: BLE001
            if not repicked and _is_model_error(exc):
                repicked = True
                with _lock:
                    _working_model = None  # model was retired mid-run: re-pick once
                continue
            delay = _rate_limit_delay(exc)
            # with Groq configured, falling back is faster than sitting out the rate-limit window
            if delay is not None and not waited and delay <= RATE_LIMIT_MAX_WAIT and not groq_configured():
                waited = True
                logger.warning("Gemini rate limit hit; waiting %.0fs before one retry", delay + 1)
                time.sleep(delay + 1)
                continue
            raise


_groq_client = None
_groq_model: str | None = None  # set once the configured model turns out to be unavailable


def _is_groq_model_error(exc: Exception) -> bool:
    return getattr(exc, "status_code", None) == 404 or "model_not_found" in str(exc)


def _pick_groq_model(client) -> str:
    models = client.models.list().data
    ids = [m.id for m in models]
    for name in GROQ_FALLBACK_MODELS:
        if name in ids:
            return name
    chat = [m for m in models if not re.search(r"whisper|orpheus|guard|tts|embed|allam", m.id)
            and (getattr(m, "context_window", 0) or 0) >= 32_000]
    if not chat:
        raise RuntimeError("Groq lists no usable chat model for this key")
    return max(chat, key=lambda m: m.context_window).id


def _ask_groq(prompt: str) -> str:
    global _groq_client, _groq_model
    from groq import Groq  # imported here so the app still starts if the package is missing

    if _groq_client is None:
        _groq_client = Groq(api_key=GROQ_API_KEY.strip(), max_retries=1)  # the SDK retries 429/5xx itself; keep it bounded
    for attempt in (1, 2):
        model = _groq_model or GROQ_MODEL
        extra = {"reasoning_effort": GROQ_REASONING_EFFORT} if model.startswith("openai/gpt-oss") else {}
        try:
            response = _groq_client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": prompt}],
                timeout=GROQ_TIMEOUT,
                **extra,
            )
            break
        except Exception as exc:  # noqa: BLE001
            if attempt == 1 and _is_groq_model_error(exc):
                _groq_model = _pick_groq_model(_groq_client)
                logger.warning("Groq model %s unavailable; using %s instead", model, _groq_model)
                continue
            raise
    text = response.choices[0].message.content
    if not text:
        raise RuntimeError("Groq returned an empty response")
    return text


def ask_gemini(prompt: str) -> str:
    """Gemini first, Groq as the automatic fallback; GeminiUnavailable when neither answers."""
    try:
        text = _ask_gemini_only(prompt)
        logger.info("provider: gemini")
        return text
    except Exception as exc:  # noqa: BLE001 - quota, timeout, outage or no key all mean "try the fallback"
        if not groq_configured():
            raise
        gemini_error = f"{type(exc).__name__}: {str(exc)[:200]}"
        logger.warning("Gemini unavailable (%s); trying Groq", gemini_error.split(":")[0])

    try:
        text = _ask_groq(prompt)
        logger.info("provider: groq")
        return text
    except Exception as exc:  # noqa: BLE001
        raise GeminiUnavailable(
            f"Gemini failed ({gemini_error}) and Groq failed ({type(exc).__name__}: {str(exc)[:200]})"
        ) from exc

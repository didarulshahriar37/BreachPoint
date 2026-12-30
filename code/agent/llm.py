"""LLM provider factory.

Which provider is used is controlled by the BREACHPOINT_LLM_PROVIDER
environment variable (default: openai).

Supported values
----------------
openai   — OpenAI API (requires BREACHPOINT_OPENAI_API_KEY)
gemini   — Google Gemini API (requires BREACHPOINT_GEMINI_API_KEY)
ollama   — Local Ollama server (requires BREACHPOINT_OLLAMA_HOST)

All providers return a LangChain BaseChatModel so the rest of the agent
code is provider-agnostic.
"""

import logging
import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from langchain_core.language_models import BaseChatModel

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Provider constants
# ---------------------------------------------------------------------------

PROVIDER_OPENAI = "openai"
PROVIDER_GEMINI = "gemini"
PROVIDER_OLLAMA = "ollama"

SUPPORTED_PROVIDERS = {PROVIDER_OPENAI, PROVIDER_GEMINI, PROVIDER_OLLAMA}

# ---------------------------------------------------------------------------
# Default model names per provider
# ---------------------------------------------------------------------------

DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_GEMINI_MODEL = "gemini-1.5-flash"
DEFAULT_OLLAMA_MODEL = "qwen3"
DEFAULT_OLLAMA_HOST = "http://localhost:11434"

# ---------------------------------------------------------------------------
# Environment variable names
# ---------------------------------------------------------------------------

ENV_PROVIDER = "BREACHPOINT_LLM_PROVIDER"
ENV_OPENAI_API_KEY = "BREACHPOINT_OPENAI_API_KEY"
ENV_OPENAI_MODEL = "BREACHPOINT_OPENAI_MODEL"
ENV_GEMINI_API_KEY = "BREACHPOINT_GEMINI_API_KEY"
ENV_GEMINI_MODEL = "BREACHPOINT_GEMINI_MODEL"
ENV_OLLAMA_HOST = "BREACHPOINT_OLLAMA_HOST"
ENV_OLLAMA_MODEL = "BREACHPOINT_OLLAMA_MODEL"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_llm() -> "BaseChatModel":
    """Return a LangChain chat model for the configured provider.

    Raises
    ------
    ValueError
        If the provider is not recognised or required env vars are missing.
    ImportError
        If the provider's LangChain integration package is not installed.
    """
    provider = os.environ.get(ENV_PROVIDER, PROVIDER_OPENAI).strip().lower()

    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(
            f"Unknown LLM provider {provider!r}. "
            f"Set {ENV_PROVIDER} to one of: {', '.join(sorted(SUPPORTED_PROVIDERS))}"
        )

    logger.info("Using LLM provider: %s", provider)

    if provider == PROVIDER_OPENAI:
        return _openai_llm()
    if provider == PROVIDER_GEMINI:
        return _gemini_llm()
    if provider == PROVIDER_OLLAMA:
        return _ollama_llm()

    # unreachable — kept to satisfy type checkers
    raise ValueError(f"Unhandled provider: {provider}")  # pragma: no cover


def get_provider_name() -> str:
    """Return the active provider name (lowercase). Useful for logging."""
    return os.environ.get(ENV_PROVIDER, PROVIDER_OPENAI).strip().lower()


# ---------------------------------------------------------------------------
# Provider implementations
# ---------------------------------------------------------------------------

def _openai_llm() -> "BaseChatModel":
    try:
        from langchain_openai import ChatOpenAI
    except ImportError as exc:
        raise ImportError(
            "langchain-openai is not installed. "
            "Run: pip install langchain-openai"
        ) from exc

    api_key = os.environ.get(ENV_OPENAI_API_KEY, "").strip()
    if not api_key:
        raise ValueError(
            f"OpenAI API key is required. Set {ENV_OPENAI_API_KEY} in your .env file."
        )

    model = os.environ.get(ENV_OPENAI_MODEL, DEFAULT_OPENAI_MODEL).strip()
    logger.debug("OpenAI model: %s", model)

    return ChatOpenAI(
        model=model,
        api_key=api_key,
        temperature=0,       # deterministic output for security decisions
        max_retries=3,
    )


def _gemini_llm() -> "BaseChatModel":
    try:
        from langchain_google_genai import ChatGoogleGenerativeAI
    except ImportError as exc:
        raise ImportError(
            "langchain-google-genai is not installed. "
            "Run: pip install langchain-google-genai"
        ) from exc

    api_key = os.environ.get(ENV_GEMINI_API_KEY, "").strip()
    if not api_key:
        raise ValueError(
            f"Gemini API key is required. Set {ENV_GEMINI_API_KEY} in your .env file."
        )

    model = os.environ.get(ENV_GEMINI_MODEL, DEFAULT_GEMINI_MODEL).strip()
    logger.debug("Gemini model: %s", model)

    return ChatGoogleGenerativeAI(
        model=model,
        google_api_key=api_key,
        temperature=0,
    )


def _ollama_llm() -> "BaseChatModel":
    try:
        from langchain_ollama import ChatOllama
    except ImportError as exc:
        raise ImportError(
            "langchain-ollama is not installed. "
            "Run: pip install langchain-ollama"
        ) from exc

    host = os.environ.get(ENV_OLLAMA_HOST, DEFAULT_OLLAMA_HOST).strip()
    model = os.environ.get(ENV_OLLAMA_MODEL, DEFAULT_OLLAMA_MODEL).strip()
    logger.debug("Ollama host: %s  model: %s", host, model)

    return ChatOllama(
        model=model,
        base_url=host,
        temperature=0,
    )

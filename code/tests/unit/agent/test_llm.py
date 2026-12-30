"""Tests for agent.llm — LLM provider factory.

The actual LangChain provider classes are never instantiated; we patch
the import so the test has no network dependency and no API key requirement.
"""

import os
from unittest.mock import MagicMock, patch

import pytest

from agent.llm import (
    ENV_GEMINI_API_KEY,
    ENV_OLLAMA_HOST,
    ENV_OLLAMA_MODEL,
    ENV_OPENAI_API_KEY,
    ENV_OPENAI_MODEL,
    ENV_PROVIDER,
    PROVIDER_GEMINI,
    PROVIDER_OLLAMA,
    PROVIDER_OPENAI,
    get_llm,
    get_provider_name,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _env(**kwargs):
    """Build an env dict with safe defaults for required keys."""
    base = {
        ENV_OPENAI_API_KEY: "sk-test",
        ENV_GEMINI_API_KEY: "gemini-test",
    }
    base.update(kwargs)
    return base


# ---------------------------------------------------------------------------
# get_provider_name
# ---------------------------------------------------------------------------

class TestGetProviderName:
    def test_default_is_openai(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(ENV_PROVIDER, None)
            assert get_provider_name() == PROVIDER_OPENAI

    def test_reads_env_var(self):
        with patch.dict(os.environ, {ENV_PROVIDER: "gemini"}):
            assert get_provider_name() == PROVIDER_GEMINI

    def test_strips_and_lowercases(self):
        with patch.dict(os.environ, {ENV_PROVIDER: "  OLLAMA  "}):
            assert get_provider_name() == PROVIDER_OLLAMA


# ---------------------------------------------------------------------------
# get_llm — unknown provider
# ---------------------------------------------------------------------------

class TestGetLLMUnknownProvider:
    def test_raises_value_error(self):
        with patch.dict(os.environ, {ENV_PROVIDER: "cohere"}):
            with pytest.raises(ValueError, match="Unknown LLM provider"):
                get_llm()


# ---------------------------------------------------------------------------
# get_llm — OpenAI
# ---------------------------------------------------------------------------

class TestGetLLMOpenAI:
    def test_returns_chat_openai_instance(self):
        mock_cls = MagicMock()
        mock_instance = MagicMock()
        mock_cls.return_value = mock_instance

        with patch.dict(os.environ, _env(**{ENV_PROVIDER: PROVIDER_OPENAI})):
            with patch.dict("sys.modules", {"langchain_openai": MagicMock(ChatOpenAI=mock_cls)}):
                result = get_llm()

        mock_cls.assert_called_once()
        assert result is mock_instance

    def test_missing_api_key_raises(self):
        with patch.dict(os.environ, {ENV_PROVIDER: PROVIDER_OPENAI}):
            os.environ.pop(ENV_OPENAI_API_KEY, None)
            with pytest.raises(ValueError, match="OpenAI API key"):
                get_llm()

    def test_custom_model_passed(self):
        mock_cls = MagicMock()
        with patch.dict(
            os.environ,
            _env(**{ENV_PROVIDER: PROVIDER_OPENAI, ENV_OPENAI_MODEL: "gpt-4o"}),
        ):
            with patch.dict("sys.modules", {"langchain_openai": MagicMock(ChatOpenAI=mock_cls)}):
                get_llm()

        _, kwargs = mock_cls.call_args
        assert kwargs.get("model") == "gpt-4o"

    def test_missing_package_raises_import_error(self):
        import builtins
        real_import = builtins.__import__

        def mock_import(name, *args, **kwargs):
            if name == "langchain_openai":
                raise ImportError("No module named 'langchain_openai'")
            return real_import(name, *args, **kwargs)

        with patch.dict(os.environ, _env(**{ENV_PROVIDER: PROVIDER_OPENAI})):
            with patch("builtins.__import__", side_effect=mock_import):
                with pytest.raises(ImportError, match="langchain-openai"):
                    get_llm()


# ---------------------------------------------------------------------------
# get_llm — Gemini
# ---------------------------------------------------------------------------

class TestGetLLMGemini:
    def test_returns_gemini_instance(self):
        mock_cls = MagicMock()
        mock_instance = MagicMock()
        mock_cls.return_value = mock_instance

        with patch.dict(os.environ, _env(**{ENV_PROVIDER: PROVIDER_GEMINI})):
            with patch.dict(
                "sys.modules",
                {"langchain_google_genai": MagicMock(ChatGoogleGenerativeAI=mock_cls)},
            ):
                result = get_llm()

        assert result is mock_instance

    def test_missing_api_key_raises(self):
        with patch.dict(os.environ, {ENV_PROVIDER: PROVIDER_GEMINI}):
            os.environ.pop(ENV_GEMINI_API_KEY, None)
            with pytest.raises(ValueError, match="Gemini API key"):
                get_llm()


# ---------------------------------------------------------------------------
# get_llm — Ollama
# ---------------------------------------------------------------------------

class TestGetLLMOllama:
    def test_returns_ollama_instance(self):
        mock_cls = MagicMock()
        mock_instance = MagicMock()
        mock_cls.return_value = mock_instance

        with patch.dict(
            os.environ,
            {
                ENV_PROVIDER: PROVIDER_OLLAMA,
                ENV_OLLAMA_HOST: "http://localhost:11434",
                ENV_OLLAMA_MODEL: "qwen3",
            },
        ):
            with patch.dict(
                "sys.modules",
                {"langchain_ollama": MagicMock(ChatOllama=mock_cls)},
            ):
                result = get_llm()

        assert result is mock_instance

    def test_custom_model_and_host_passed(self):
        mock_cls = MagicMock()

        with patch.dict(
            os.environ,
            {
                ENV_PROVIDER: PROVIDER_OLLAMA,
                ENV_OLLAMA_HOST: "http://my-server:11434",
                ENV_OLLAMA_MODEL: "llama3",
            },
        ):
            with patch.dict(
                "sys.modules",
                {"langchain_ollama": MagicMock(ChatOllama=mock_cls)},
            ):
                get_llm()

        _, kwargs = mock_cls.call_args
        assert kwargs.get("model") == "llama3"
        assert kwargs.get("base_url") == "http://my-server:11434"

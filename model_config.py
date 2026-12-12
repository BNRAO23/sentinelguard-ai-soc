"""
model_config.py - Centralized Groq (openai/gpt-oss-120b) configuration.

Reads GROQ_API_KEY in this priority order:
  1. Streamlit Cloud / local `.streamlit/secrets.toml` (`st.secrets`)
  2. Environment variable / `.env` file (`os.getenv`)
"""

import os
from pathlib import Path
from typing import Type

from dotenv import load_dotenv
from langchain_groq import ChatGroq
from pydantic import BaseModel

GROQ_MODEL = "openai/gpt-oss-120b"

# Load local .env if present (useful for CLI tests outside `streamlit run`)
_BASE_DIR = Path(__file__).resolve().parent
for candidate in (_BASE_DIR / ".env", _BASE_DIR.parent / ".env"):
    if candidate.exists():
        load_dotenv(candidate, override=False)


def get_groq_api_key() -> str:
    """Return GROQ_API_KEY from st.secrets first, then environment variables."""
    try:
        import streamlit as st

        if "GROQ_API_KEY" in st.secrets:
            val = str(st.secrets["GROQ_API_KEY"]).strip()
            if val:
                return val
    except Exception:
        # Not running inside Streamlit or secrets.toml not present
        pass

    return os.getenv("GROQ_API_KEY", "").strip()


def has_groq_key() -> bool:
    """Return True if a non-empty GROQ_API_KEY is configured."""
    return bool(get_groq_api_key())


def get_groq_model(temperature: float = 0.0, max_tokens: int = 800) -> ChatGroq:
    """Instantiate Groq's openai/gpt-oss-120b model.

    openai/gpt-oss-120b uses reasoning tokens that count toward max_tokens,
    so we add headroom and keep reasoning_effort="low" for fast, reliable turns.
    """
    api_key = get_groq_api_key()
    if not api_key:
        raise RuntimeError(
            "GROQ_API_KEY not found. Add it to `.streamlit/secrets.toml` "
            "(or Streamlit Cloud App Settings -> Secrets) or `.env`."
        )
    return ChatGroq(
        api_key=api_key,
        model=GROQ_MODEL,
        temperature=temperature,
        max_tokens=max_tokens + 450,
        reasoning_effort="low",
        max_retries=4,
    )


def structured_llm(model: ChatGroq, schema: Type[BaseModel]):
    """Bind a Pydantic schema using Groq's strict JSON Schema structured output.

    Using method='json_schema' with strict=True avoids Groq 400 tool_use_failed
    errors where the model answers in prose instead of invoking a forced tool.
    """
    return model.with_structured_output(schema, method="json_schema", strict=True)

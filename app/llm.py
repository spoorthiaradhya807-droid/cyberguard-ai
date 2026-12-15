import httpx
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_google_genai.chat_models import GoogleAPIError, GoogleRateLimitError

from app.config import get_settings

# Temporary failures only: 5xx (overloaded / deadline), 429 (rate limit), and network faults such as a dropped
# connection (httpx.ConnectError, "WinError 10054"), a read error or a timeout. The evaluation (Step 13) found that
# a dropped connection used to end a whole investigation because it was not in this list.
# Permanent errors (bad key, missing model, invalid request) are never retried.
RETRYABLE = (GoogleAPIError, GoogleRateLimitError, TimeoutError, ConnectionError, httpx.TransportError)


def get_llm(
    temperature: float | None = None,
    timeout: int = 90,
    max_retries: int = 2,
    model: str | None = None,
) -> ChatGoogleGenerativeAI:
    """Build one plain Gemini chat model. Optional settings are only passed when set."""
    settings = get_settings()
    kwargs: dict = {
        "model": model or settings.gemini_model,
        "google_api_key": settings.google_api_key,
        "timeout": timeout,
        "max_retries": max_retries,
    }
    if temperature is not None:
        kwargs["temperature"] = temperature
    if settings.gemini_thinking_budget is not None:
        kwargs["thinking_budget"] = settings.gemini_thinking_budget
    return ChatGoogleGenerativeAI(**kwargs)


class ResilientLLM:
    """Wraps a model so temporary Google failures are retried, then handed to a backup model.

    Agents only call `with_structured_output(schema)`, so that is all this class provides.
    """

    def __init__(self, primary, fallback=None, attempts: int = 4, wait: dict | None = None):
        self.primary = primary
        self.fallback = fallback
        self.attempts = max(1, attempts)
        # Waits grow roughly 2 s, 4 s, 8 s ... (with jitter), capped at 20 s.
        self.wait = wait or {"initial": 2.0, "max": 20.0}

    def _with_retry(self, runnable, attempts: int):
        return runnable.with_retry(
            retry_if_exception_type=RETRYABLE,
            stop_after_attempt=attempts,
            wait_exponential_jitter=True,
            exponential_jitter_params=self.wait,
        )

    def with_structured_output(self, schema, **kwargs):
        chain = self._with_retry(self.primary.with_structured_output(schema, **kwargs), self.attempts)
        if self.fallback is not None:
            backup = self._with_retry(
                self.fallback.with_structured_output(schema, **kwargs), max(2, self.attempts // 2)
            )
            chain = chain.with_fallbacks([backup], exceptions_to_handle=RETRYABLE)
        return chain


def get_agent_llm() -> ResilientLLM:
    """The model the agents use: retries on overload, optional backup model."""
    settings = get_settings()
    primary = get_llm(max_retries=0)  # retries are handled by ResilientLLM, not twice
    fallback = None
    if settings.gemini_fallback_model and settings.gemini_fallback_model != settings.gemini_model:
        fallback = get_llm(max_retries=0, model=settings.gemini_fallback_model)
    return ResilientLLM(primary, fallback, attempts=settings.llm_retry_attempts)

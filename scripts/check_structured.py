"""Times four Gemini calls, simplest first, to find out where a failure starts."""
import argparse
import time
from pathlib import Path

from pydantic import BaseModel

from app.agents.schemas import SupervisorPlan, TriageResult
from app.config import get_settings
from app.llm import get_llm


class Tiny(BaseModel):
    answer: str


def timed(label: str, call) -> None:
    start = time.time()
    try:
        call()
        print(f"{label}: OK in {time.time() - start:.1f} s")
    except Exception as exc:  # noqa: BLE001
        text = str(exc).replace("\n", " ")[:160]
        print(f"{label}: FAILED after {time.time() - start:.1f} s -> {type(exc).__name__}: {text}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=None, help="model to test (default: GEMINI_MODEL from .env)")
    args = parser.parse_args()

    settings = get_settings()
    if not settings.google_api_key:
        raise SystemExit("GOOGLE_API_KEY is empty. Check your .env file.")
    model = args.model or settings.gemini_model
    llm = get_llm(timeout=60, max_retries=0, model=model)  # no hidden retries: honest timings
    alert = Path("data/samples/sample_alert.txt").read_text(encoding="utf-8")
    print(f"Model: {model} | thinking budget: {settings.gemini_thinking_budget}")

    timed("1) plain text          ", lambda: llm.invoke("Reply with the single word: ready"))
    timed("2) tiny structured     ", lambda: llm.with_structured_output(Tiny).invoke("Set answer to 'ready'."))
    timed("3) supervisor plan     ", lambda: llm.with_structured_output(SupervisorPlan).invoke(
        f"Write a plan to investigate this alert, for agents alert_triage and verification_reporting:\n{alert}"))
    timed("4) triage schema       ", lambda: llm.with_structured_output(TriageResult).invoke(
        f"Triage this alert. Copy indicator values exactly:\n<alert_data>\n{alert}\n</alert_data>"))


if __name__ == "__main__":
    main()

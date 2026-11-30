from app.config import get_settings
from app.llm import get_llm


def main() -> None:
    settings = get_settings()
    if not settings.google_api_key:
        print("GOOGLE_API_KEY is empty. Check your .env file.")
        raise SystemExit(1)

    print("Model:", settings.gemini_model)
    print("Calling Gemini (waits up to 60 seconds)...")
    reply = get_llm().invoke("Reply with exactly: CyberGuard connection OK")
    print("Reply:", reply.text)


if __name__ == "__main__":
    main()

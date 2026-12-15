"""Container entry point: starts the API or the UI, chosen by SERVICE_ROLE (api or ui).

Written in Python (not a shell script) so Windows line endings in git cannot break it.
    SERVICE_ROLE=api  -> uvicorn app.main:app           (default port 8001)
    SERVICE_ROLE=ui   -> streamlit run ui/app.py        (default port 8501)
Hosting platforms such as Render set PORT; it wins over the default.
"""
import os
import sys


def build_command(role: str, port: str | None = None) -> list[str]:
    role = (role or "api").strip().lower()
    if role == "api":
        return [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", port or "8001",
                "--proxy-headers", "--forwarded-allow-ips", "*"]
    if role == "ui":
        return [sys.executable, "-m", "streamlit", "run", "ui/app.py", "--server.port", port or "8501",
                "--server.address", "0.0.0.0", "--server.headless", "true", "--browser.gatherUsageStats", "false",
                "--client.toolbarMode", "viewer"]
    raise ValueError(f"SERVICE_ROLE must be 'api' or 'ui', not {role!r}")


def main() -> None:
    try:
        command = build_command(os.environ.get("SERVICE_ROLE", "api"), os.environ.get("PORT"))
    except ValueError as exc:
        sys.exit(str(exc))
    print("Starting:", " ".join(command), flush=True)
    os.execv(command[0], command)


if __name__ == "__main__":
    main()

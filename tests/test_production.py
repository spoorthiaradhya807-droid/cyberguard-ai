"""Production hardening: login rate limit, registration control, startup checks, docs switched off."""
import os
import subprocess
import sys
from pathlib import Path

from app.config import Settings
from app.core.ratelimit import MAX_KEYS, FailureLimiter
from app.core.startup_checks import registration_allowed, settings_problems

ROOT = Path(__file__).resolve().parent.parent
GOOD = dict(environment="production", jwt_secret_key="k" * 40, google_api_key="dummy",
            database_url="postgresql+psycopg://u:p@db.example.com/x", registration_enabled=False)


def settings(**overrides) -> Settings:
    return Settings(_env_file=None, **{**GOOD, **overrides})


# ---------------------------------------------------------------- limiter
class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_limiter_blocks_after_max_failures_and_frees_after_the_window():
    clock = Clock()
    limiter = FailureLimiter(3, 60, clock)
    for _ in range(3):
        assert limiter.retry_after("a") == 0
        limiter.record_failure("a")
    wait = limiter.retry_after("a")
    assert 1 <= wait <= 61 and limiter.retry_after("b") == 0
    clock.now += 61
    assert limiter.retry_after("a") == 0


def test_limiter_clear_and_memory_bound():
    limiter = FailureLimiter(1, 60, Clock())
    limiter.record_failure("a")
    assert limiter.retry_after("a") > 0
    limiter.clear("a")
    assert limiter.retry_after("a") == 0
    for i in range(MAX_KEYS + 50):
        limiter.record_failure(f"k{i}")
    assert len(limiter._events) <= MAX_KEYS


def login(client, email, password):
    return client.post("/auth/login", data={"username": email, "password": password})


def test_six_bad_logins_lock_that_email_for_a_while_but_not_others(client):
    client.post("/auth/register", json={"email": "a@example.com", "password": "correct-horse-1"})
    client.post("/auth/register", json={"email": "b@example.com", "password": "correct-horse-1"})
    for _ in range(5):
        assert login(client, "a@example.com", "wrong-password").status_code == 401
    blocked = login(client, "a@example.com", "correct-horse-1")  # even the right password waits
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) > 0
    assert "Too many failed logins" in blocked.json()["detail"]
    assert login(client, "b@example.com", "correct-horse-1").status_code == 200


def test_a_successful_login_resets_that_accounts_counter(client):
    client.post("/auth/register", json={"email": "a@example.com", "password": "correct-horse-1"})
    for _ in range(4):
        login(client, "a@example.com", "wrong-password")
    assert login(client, "a@example.com", "correct-horse-1").status_code == 200
    for _ in range(4):
        assert login(client, "a@example.com", "wrong-password").status_code == 401


def test_spraying_many_emails_from_one_address_is_stopped(client):
    for i in range(30):
        assert login(client, f"user{i}@example.com", "wrong-password").status_code == 401
    assert login(client, "someone-new@example.com", "wrong-password").status_code == 429


# ---------------------------------------------------------------- registration
def test_registration_rules():
    assert registration_allowed("x@example.com", Settings(_env_file=None))
    assert not registration_allowed("x@example.com", settings(registration_enabled=False))
    allow = settings(registration_enabled=True, registration_allowed_emails="Me@Example.com, @uni.edu")
    assert registration_allowed("me@example.com", allow) and registration_allowed("Anyone@UNI.edu", allow)
    assert not registration_allowed("evil@example.com", allow) and not registration_allowed("x@notuni.edu.evil.com", allow)


def test_closed_registration_returns_403(client, monkeypatch):
    import app.api.auth as auth_module

    monkeypatch.setattr(auth_module, "get_settings", lambda: settings(registration_enabled=False))
    response = client.post("/auth/register", json={"email": "new@example.com", "password": "correct-horse-1"})
    assert response.status_code == 403


# ---------------------------------------------------------------- startup checks
def test_production_checks_list_problems_without_printing_secrets():
    errors, warnings = settings_problems(settings(jwt_secret_key="short-secret", google_api_key="",
                                                  database_url="postgresql+psycopg://cyberguard:cyberguard_dev_password@localhost:5432/cyberguard",
                                                  registration_enabled=True))
    text = " ".join(errors + warnings)
    assert len(errors) == 3 and len(warnings) == 1
    assert "short-secret" not in text and "cyberguard_dev_password" not in text.replace("DATABASE_URL still points", "")


def test_good_production_settings_and_development_pass():
    assert settings_problems(settings()) == ([], [])
    assert settings_problems(Settings(_env_file=None, environment="development", jwt_secret_key="")) == ([], [])


def run_app(env: dict, code: str) -> subprocess.CompletedProcess:
    full_env = {**os.environ, "NVD_ENABLED": "false", "THREATFOX_ENABLED": "false", **env}
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=full_env, capture_output=True, text=True, timeout=120)


PROD_ENV = {"ENVIRONMENT": "production", "JWT_SECRET_KEY": "k" * 40, "GOOGLE_API_KEY": "dummy",
            "DATABASE_URL": "postgresql+psycopg://u:p@db.example.com/x", "REGISTRATION_ENABLED": "false"}


def test_production_app_hides_docs_and_trims_health():
    code = ("from fastapi.testclient import TestClient\nimport app.main as m\n"
            "with TestClient(m.app) as c:\n"
            "    print(m.app.docs_url, m.app.openapi_url, c.get('/docs').status_code, c.get('/openapi.json').status_code, c.get('/health').json())")
    result = run_app(PROD_ENV, code)
    assert result.returncode == 0, result.stderr[-500:]
    assert result.stdout.strip().splitlines()[-1] == "None None 404 404 {'status': 'ok'}"


def test_production_server_refuses_to_start_with_a_weak_secret():
    code = ("from fastapi.testclient import TestClient\nimport app.main as m\n"
            "with TestClient(m.app) as c:\n    print('STARTED')")
    result = run_app({**PROD_ENV, "JWT_SECRET_KEY": "weaksecret"}, code)
    assert result.returncode != 0 and "STARTED" not in result.stdout
    assert "JWT_SECRET_KEY" in result.stderr and "weaksecret" not in result.stderr


# ---------------------------------------------------------------- container files
def test_start_script_builds_the_right_commands():
    from scripts.start import build_command

    api = build_command("api", "10000")
    assert api[1:4] == ["-m", "uvicorn", "app.main:app"] and api[api.index("--port") + 1] == "10000" and "--proxy-headers" in api
    ui = build_command("UI ", None)
    assert ui[1:5] == ["-m", "streamlit", "run", "ui/app.py"] and ui[ui.index("--server.port") + 1] == "8501"
    assert build_command("", None)[3] == "app.main:app"  # api by default
    import pytest

    with pytest.raises(ValueError):
        build_command("worker")


def test_secrets_are_kept_out_of_the_image_and_the_blueprint():
    ignore = (ROOT / ".dockerignore").read_text()
    for needle in (".env", "data/raw", "data/uploads", ".git"):
        assert needle in ignore.splitlines()
    blueprint = (ROOT / "render.yaml").read_text()
    for secret in ("GOOGLE_API_KEY", "DATABASE_URL"):
        block = blueprint.split(secret, 1)[1].splitlines()[1]
        assert "sync: false" in block, f"{secret} must be entered in the dashboard, not stored in the file"
    assert "AIza" not in blueprint and "postgresql+psycopg://" not in blueprint.replace("# ", "").split("DATABASE_URL")[0]


def test_dockerfile_basics():
    text = (ROOT / "Dockerfile").read_text()
    assert "USER app" in text and "ENVIRONMENT=production" in text and 'CMD ["python", "-m", "scripts.start"]' in text
    assert "COPY .env" not in text and "COPY . " not in text  # only named folders are copied

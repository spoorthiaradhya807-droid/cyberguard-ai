from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    app_name: str = "CyberGuard AI"
    environment: str = "development"

    google_api_key: str = ""
    gemini_model: str = "gemini-3.8-flash"
    # Optional: limit how long the model "thinks" (0 = off). Leave unset for the model default.
    gemini_thinking_budget: int | None = None
    # Optional backup model, used only when the main model stays overloaded after retries.
    gemini_fallback_model: str = ""
    llm_retry_attempts: int = 4

    database_url: str = (
        "postgresql+psycopg://cyberguard:cyberguard_dev_password@localhost:5432/cyberguard"
    )

    # Authentication. JWT_SECRET_KEY must be set in .env (see scripts/generate_secret.py).
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # Who may create an account. For a public deployment set REGISTRATION_ENABLED=false after you have made your
    # own account, or list the allowed addresses: REGISTRATION_ALLOWED_EMAILS=me@example.com,@myuniversity.edu
    registration_enabled: bool = True
    registration_allowed_emails: str = ""

    # Login protection: failed logins are counted in memory (one server process) per IP+email and per IP.
    login_max_failures_per_email: int = 5
    login_max_failures_per_ip: int = 30
    login_window_seconds: int = 900

    # Agent workflow
    max_agent_steps: int = 12
    max_alert_chars: int = 20000

    # Log uploads
    upload_dir: str = "data/uploads"
    max_upload_bytes: int = 5_000_000
    max_log_events: int = 50_000

    # Dataset analysis: the trained UNSW-NB15 baseline (made by scripts/train_baseline.py)
    flow_model_path: str = "data/processed/unsw_baseline.npz"
    flow_metrics_path: str = "data/processed/unsw_baseline_metrics.json"

    # MITRE ATT&CK knowledge base (built by scripts/build_attack_index.py)
    attack_json_path: str = "data/raw/mitre/enterprise-attack.json"
    attack_index_dir: str = "data/processed/attack_index"

    # NVD CVE API (public). A free API key makes lookups much faster but is optional.
    nvd_enabled: bool = True
    nvd_api_key: str = ""
    nvd_cache_dir: str = "data/processed/nvd_cache"
    nvd_cache_hours: float = 24
    nvd_timeout: float = 20

    # Threat intelligence: abuse.ch ThreatFox. Needs a free Auth-Key from https://auth.abuse.ch/
    threatfox_enabled: bool = True
    threatfox_auth_key: str = ""
    threatfox_timeout: float = 20


@lru_cache
def get_settings() -> Settings:
    return Settings()

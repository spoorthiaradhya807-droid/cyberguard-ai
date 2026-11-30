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

    database_url: str = (
        "postgresql+psycopg://cyberguard:cyberguard_dev_password@localhost:5432/cyberguard"
    )

    # Authentication. JWT_SECRET_KEY must be set in .env (see scripts/generate_secret.py).
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60


@lru_cache
def get_settings() -> Settings:
    return Settings()

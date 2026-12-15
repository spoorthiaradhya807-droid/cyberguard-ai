"""Refuse to start a PRODUCTION server with unsafe settings. Messages never include secret values."""
from app.config import Settings

LOCAL_DB_MARKERS = ("localhost", "127.0.0.1", "cyberguard_dev_password")


def settings_problems(settings: Settings) -> tuple[list[str], list[str]]:
    """Returns (errors, warnings). Only ENVIRONMENT=production is checked."""
    errors: list[str] = []
    warnings: list[str] = []
    if settings.environment.lower() != "production":
        return errors, warnings
    if len(settings.jwt_secret_key) < 32:
        errors.append("JWT_SECRET_KEY is missing or shorter than 32 characters")
    if not settings.google_api_key:
        errors.append("GOOGLE_API_KEY is not set")
    if any(marker in settings.database_url for marker in LOCAL_DB_MARKERS):
        errors.append("DATABASE_URL still points to a local or default development database")
    if settings.registration_enabled and not settings.registration_allowed_emails.strip():
        warnings.append("registration is open to anyone who can reach this server "
                        "(set REGISTRATION_ENABLED=false or REGISTRATION_ALLOWED_EMAILS)")
    return errors, warnings


def registration_allowed(email: str, settings: Settings) -> bool:
    """False if registration is closed, or an allow-list exists and the address is not on it.
    List entries are full addresses (me@x.com) or domains starting with @ (@university.edu)."""
    if not settings.registration_enabled:
        return False
    entries = [e.strip().lower() for e in settings.registration_allowed_emails.split(",") if e.strip()]
    if not entries:
        return True
    email = email.strip().lower()
    return any(email == e or (e.startswith("@") and email.endswith(e)) for e in entries)

from fastapi import FastAPI

from app.api import auth, dashboard, investigations, uploads
from app.config import get_settings

settings = get_settings()
app = FastAPI(title=settings.app_name, version="0.5.0")
app.include_router(auth.router)
app.include_router(uploads.router)
app.include_router(investigations.router)
app.include_router(dashboard.router)


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "app": settings.app_name,
        "environment": settings.environment,
        "gemini_key_configured": bool(settings.google_api_key),
        "auth_configured": len(settings.jwt_secret_key) >= 32,
    }

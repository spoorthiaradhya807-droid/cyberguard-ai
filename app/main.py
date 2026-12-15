import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api import auth, dashboard, investigations, uploads
from app.config import get_settings
from app.core.startup_checks import settings_problems

settings = get_settings()
logger = logging.getLogger(__name__)
IS_PRODUCTION = settings.environment.lower() == "production"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    errors, warnings = settings_problems(settings)
    for warning in warnings:
        logger.warning("Production settings: %s", warning)
    if errors:
        raise RuntimeError("Unsafe production settings: " + "; ".join(errors))
    yield


# In production the interactive API pages (/docs, /redoc, /openapi.json) are switched off.
app = FastAPI(
    title=settings.app_name,
    version="0.6.0",
    lifespan=lifespan,
    docs_url=None if IS_PRODUCTION else "/docs",
    redoc_url=None if IS_PRODUCTION else "/redoc",
    openapi_url=None if IS_PRODUCTION else "/openapi.json",
)
app.include_router(auth.router)
app.include_router(uploads.router)
app.include_router(investigations.router)
app.include_router(dashboard.router)


@app.get("/health")
def health() -> dict:
    if IS_PRODUCTION:  # tell the outside world as little as possible
        return {"status": "ok"}
    return {
        "status": "ok",
        "app": settings.app_name,
        "environment": settings.environment,
        "gemini_key_configured": bool(settings.google_api_key),
        "auth_configured": len(settings.jwt_secret_key) >= 32,
    }

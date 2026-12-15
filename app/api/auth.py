from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.config import get_settings
from app.core.ratelimit import FailureLimiter
from app.core.startup_checks import registration_allowed
from app.core.security import (
    DUMMY_HASH,
    create_access_token,
    hash_password,
    verify_password,
)
from app.db.models import User
from app.db.session import get_db
from app.schemas.auth import RegisterRequest, TokenResponse, UserOut

router = APIRouter(prefix="/auth", tags=["auth"])

_settings = get_settings()
# Failed logins only. One limiter per email+IP (stops guessing one account) and one per IP (stops spraying many).
email_limiter = FailureLimiter(_settings.login_max_failures_per_email, _settings.login_window_seconds)
ip_limiter = FailureLimiter(_settings.login_max_failures_per_ip, _settings.login_window_seconds)


def reset_login_limits() -> None:
    email_limiter.reset()
    ip_limiter.reset()


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> User:
    email = payload.email.lower()
    if not registration_allowed(email, get_settings()):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Registration is not available for this email.")
    existing = db.scalar(select(User).where(User.email == email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )
    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
    )
    db.add(user)
    db.commit()
    return user


@router.post("/login", response_model=TokenResponse)
def login(
    request: Request, form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)
) -> TokenResponse:
    email = form.username.strip().lower()
    ip = request.client.host if request.client else "unknown"
    pair_key, ip_key = f"{ip}|{email}", ip
    wait = max(email_limiter.retry_after(pair_key), ip_limiter.retry_after(ip_key))
    if wait:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed logins. Try again in {max(1, wait // 60)} minute(s).",
            headers={"Retry-After": str(wait)},
        )
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        verify_password(form.password, DUMMY_HASH)  # keep timing similar
        password_ok = False
    else:
        password_ok = verify_password(form.password, user.hashed_password)

    if user is None or not password_ok:
        email_limiter.record_failure(pair_key)
        ip_limiter.record_failure(ip_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    email_limiter.clear(pair_key)
    return TokenResponse(access_token=create_access_token(user.id))


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)) -> User:
    return current_user

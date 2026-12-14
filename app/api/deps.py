import logging

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session, sessionmaker

from app.core.security import decode_access_token
from app.db.models import User
from app.db.session import SessionLocal, get_db

logger = logging.getLogger(__name__)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def get_current_user(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    user_id = decode_access_token(token)
    if user_id is None:
        raise unauthorized
    user = db.get(User, user_id)
    if user is None:
        raise unauthorized
    return user


def get_session_factory() -> sessionmaker:
    """Background tasks need their own database sessions."""
    return SessionLocal


def get_workflow_dep():
    """The compiled agent graph. Built lazily so /health works without the database."""
    from app.agents.runtime import get_workflow

    try:
        return get_workflow()
    except Exception as exc:  # noqa: BLE001
        logger.exception("Agent workflow could not start")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Agent workflow unavailable ({type(exc).__name__}). Check the server log.",
        ) from exc

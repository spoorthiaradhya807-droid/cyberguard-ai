from sqlalchemy import select

from app.db import models  # noqa: F401
from app.db.models import User
from app.db.session import SessionLocal

with SessionLocal() as db:
    users = db.scalars(select(User).order_by(User.created_at)).all()
    print(f"{len(users)} account(s):")
    for user in users:
        print(f"  {user.email}   (created {user.created_at:%Y-%m-%d %H:%M})")
import hashlib
import re
import uuid
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.config import get_settings
from app.db.models import UploadedFile, User
from app.db.session import get_db

router = APIRouter(prefix="/uploads", tags=["uploads"])

ALLOWED_EXTENSIONS = {".log", ".txt", ".json", ".jsonl", ".ndjson", ".csv"}
CHUNK = 64 * 1024


class UploadOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    original_name: str
    size_bytes: int
    sha256: str
    created_at: datetime


def clean_name(name: str | None) -> str:
    """Display name only. The file is stored under a random name, never this one."""
    base = re.split(r"[\\/]", name or "upload")[-1]
    base = re.sub(r"[^\w.\- ]", "_", base).strip(" .")[:120]
    return base or "upload"


@router.post("", response_model=UploadOut, status_code=status.HTTP_201_CREATED)
async def upload_log(
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UploadedFile:
    settings = get_settings()
    name = clean_name(file.filename)
    extension = Path(name).suffix.lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=415, detail=f"Unsupported file type. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}"
        )

    chunks: list[bytes] = []
    size = 0
    digest = hashlib.sha256()
    while chunk := await file.read(CHUNK):
        size += len(chunk)
        if size > settings.max_upload_bytes:
            raise HTTPException(
                status_code=413, detail=f"File is larger than {settings.max_upload_bytes // 1_000_000} MB."
            )
        digest.update(chunk)
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data.strip():
        raise HTTPException(status_code=400, detail="The file is empty.")
    if b"\x00" in data and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise HTTPException(status_code=415, detail="This looks like a binary file, not a text log.")

    folder = Path(settings.upload_dir) / user.id
    folder.mkdir(parents=True, exist_ok=True)
    stored = folder / f"{uuid.uuid4().hex}{extension}"
    stored.write_bytes(data)

    upload = UploadedFile(
        user_id=user.id,
        original_name=name,
        stored_path=str(stored),
        size_bytes=size,
        sha256=digest.hexdigest(),
    )
    db.add(upload)
    db.commit()
    return upload

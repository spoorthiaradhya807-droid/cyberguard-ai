import os

# Set BEFORE the app is imported: a real-looking secret for tokens, and a database
# address that cannot connect, so tests never touch your real Neon database.
os.environ["JWT_SECRET_KEY"] = "test-secret-" + "x" * 40
os.environ["ATTACK_INDEX_DIR"] = "data/processed/__no_attack_index_for_tests__"
os.environ["NVD_ENABLED"] = "false"  # tests never call the real NVD
os.environ["THREATFOX_ENABLED"] = "false"  # ... or the real ThreatFox
os.environ["DATABASE_URL"] = "postgresql+psycopg://x:x@127.0.0.1:1/x"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.agents.graph import build_graph  # noqa: E402
from app.api.deps import get_session_factory, get_workflow_dep  # noqa: E402
from app.db import models  # noqa: E402,F401
from app.db.session import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402
from tests.fakes import FakeLLM  # noqa: E402


@pytest.fixture()
def fake_llm():
    return FakeLLM()


@pytest.fixture()
def client(fake_llm):
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    workflow = build_graph(fake_llm, InMemorySaver())

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_session_factory] = lambda: TestingSession
    app.dependency_overrides[get_workflow_dep] = lambda: workflow
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def _fresh_login_limits():
    from app.api.auth import reset_login_limits

    reset_login_limits()
    yield
    reset_login_limits()

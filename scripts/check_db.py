from sqlalchemy import func, select, text

from app.db import models  # noqa: F401  (registers the tables)
from app.db.models import Approval, ApprovalDecision, Investigation, User
from app.db.session import Base, SessionLocal, engine


def main() -> None:
    with engine.connect() as conn:
        version = conn.execute(text("select version()")).scalar_one()
    print("Connected to:", version.split(",")[0])

    Base.metadata.create_all(engine)
    print("Tables ready:", ", ".join(sorted(Base.metadata.tables)))

    # Round-trip test inside a transaction that is rolled back (nothing is kept).
    with SessionLocal() as db:
        user = User(email="check@example.com", hashed_password="not-a-real-hash")
        inv = Investigation(user=user, title="Database round-trip test")
        inv.result = {"findings": [{"agent": "triage", "severity": "high"}]}
        inv.approvals.append(
            Approval(gate="final_report", decision=ApprovalDecision.PENDING)
        )
        db.add(user)
        db.flush()

        count = db.scalar(select(func.count()).select_from(Investigation))
        loaded = db.get(Investigation, inv.id)
        assert loaded is not None and loaded.result["findings"][0]["agent"] == "triage"
        assert loaded.approvals[0].gate == "final_report"
        print("Round-trip OK. Investigations seen inside test transaction:", count)
        db.rollback()
    print("Database check passed (test data rolled back).")


if __name__ == "__main__":
    main()

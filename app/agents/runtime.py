import logging
import threading

from app.agents.graph import build_graph
from app.config import get_settings
from app.llm import get_agent_llm

logger = logging.getLogger(__name__)
_lock = threading.Lock()
_workflow = None


def get_workflow():
    """Build the compiled graph once, with checkpoints stored in PostgreSQL."""
    global _workflow
    with _lock:
        if _workflow is None:
            from langgraph.checkpoint.postgres import PostgresSaver
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool

            settings = get_settings()
            if not settings.google_api_key:
                raise RuntimeError("GOOGLE_API_KEY is not set")
            conninfo = settings.database_url.replace("postgresql+psycopg://", "postgresql://", 1)
            pool = ConnectionPool(
                conninfo=conninfo,
                min_size=1,
                max_size=5,
                kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row},
                check=ConnectionPool.check_connection,
                open=True,
            )
            saver = PostgresSaver(pool)
            saver.setup()
            _workflow = build_graph(get_agent_llm(), saver, max_steps=settings.max_agent_steps)
            logger.info("Agent workflow ready")
        return _workflow

import logging
from functools import lru_cache
from pathlib import Path

from app.config import get_settings
from app.rag.store import TECHNIQUES_FILE, AttackStore

logger = logging.getLogger(__name__)


@lru_cache
def get_attack_store() -> AttackStore | None:
    """The shared knowledge base, or None if scripts/build_attack_index.py has not been run."""
    folder = Path(get_settings().attack_index_dir)
    if not (folder / TECHNIQUES_FILE).is_file():
        logger.warning("ATT&CK index not found in %s - the mapping agent will be skipped.", folder)
        return None
    store = AttackStore.load(folder)
    logger.info("ATT&CK index loaded: %s techniques, backend %s", len(store.techniques), store.backend)
    return store

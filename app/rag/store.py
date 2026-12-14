"""The ATT&CK knowledge base: ChromaDB for search, with a numpy fallback if Chroma cannot run."""
import json
import logging
from pathlib import Path

import numpy as np

from app.rag.attack_loader import Technique
from app.rag.embeddings import HashedTfidf

logger = logging.getLogger(__name__)
COLLECTION = "attack_techniques"
TECHNIQUES_FILE = "techniques.json"
VECTORIZER_FILE = "vectorizer.json"
CHROMA_SUBDIR = "chroma"


def document_text(t: dict) -> str:
    """What gets embedded. The name is repeated so that it counts for more than the long description."""
    return f"{t['name']}. {t['name']}. {t['name']}. {' '.join(t['tactics'])}. {t['description'][:1500]}"


class AttackStore:
    def __init__(self, techniques: list[dict], meta: dict, vectorizer: HashedTfidf, index_dir: Path,
                 use_chroma: bool = True) -> None:
        self.techniques = techniques
        self.by_id = {t["id"]: t for t in techniques}
        self.meta = meta
        self.vectorizer = vectorizer
        self.backend = "numpy"
        self._collection = None
        self._matrix: np.ndarray | None = None
        if use_chroma:
            try:
                import chromadb

                client = chromadb.PersistentClient(path=str(index_dir / CHROMA_SUBDIR))
                self._collection = client.get_collection(COLLECTION)
                if self._collection.count() != len(techniques):
                    raise RuntimeError("Chroma index does not match techniques.json; rebuild it")
                self.backend = "chromadb"
            except Exception as exc:  # noqa: BLE001 - Chroma can fail for many environment reasons
                logger.warning("ChromaDB unavailable (%s: %s); using numpy search.", type(exc).__name__, exc)
                self._collection = None
        if self._collection is None:
            self._matrix = vectorizer.transform([document_text(t) for t in techniques])

    # ---- building ----
    @classmethod
    def build(cls, techniques: list[Technique], meta: dict, index_dir: str | Path) -> "AttackStore":
        folder = Path(index_dir)
        folder.mkdir(parents=True, exist_ok=True)
        records = [t.to_dict() for t in techniques]
        docs = [document_text(t) for t in records]
        vectorizer = HashedTfidf().fit(docs)
        (folder / TECHNIQUES_FILE).write_text(json.dumps({"meta": meta, "techniques": records}), encoding="utf-8")
        (folder / VECTORIZER_FILE).write_text(json.dumps(vectorizer.to_dict()), encoding="utf-8")
        try:
            import chromadb

            client = chromadb.PersistentClient(path=str(folder / CHROMA_SUBDIR))
            try:
                client.delete_collection(COLLECTION)
            except Exception:  # noqa: BLE001 - the collection may not exist yet
                pass
            collection = client.create_collection(COLLECTION, metadata={"hnsw:space": "cosine"})
            matrix = vectorizer.transform(docs)
            for start in range(0, len(records), 200):
                part = records[start : start + 200]
                collection.add(
                    ids=[t["id"] for t in part],
                    embeddings=matrix[start : start + 200].tolist(),
                    documents=[t["name"] for t in part],
                    metadatas=[{"name": t["name"], "tactics": ", ".join(t["tactics"])} for t in part],
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not build the ChromaDB index (%s: %s); numpy fallback will be used.",
                           type(exc).__name__, exc)
        return cls.load(folder)

    @classmethod
    def load(cls, index_dir: str | Path, use_chroma: bool = True) -> "AttackStore":
        folder = Path(index_dir)
        payload = json.loads((folder / TECHNIQUES_FILE).read_text(encoding="utf-8"))
        vectorizer = HashedTfidf.from_dict(json.loads((folder / VECTORIZER_FILE).read_text(encoding="utf-8")))
        return cls(payload["techniques"], payload["meta"], vectorizer, folder, use_chroma)

    # ---- using ----
    @property
    def valid_ids(self) -> set[str]:
        return set(self.by_id)

    def get(self, technique_id: str) -> dict | None:
        return self.by_id.get(technique_id)

    def search(self, query: str, k: int = 5) -> list[dict]:
        vec = self.vectorizer.transform_one(query)
        if not vec.any():
            return []
        if self._collection is not None:
            res = self._collection.query(query_embeddings=[vec.tolist()], n_results=min(k, len(self.techniques)))
            pairs = [(i, 1.0 - d) for i, d in zip(res["ids"][0], res["distances"][0])]
        else:
            scores = self._matrix @ vec
            order = np.argsort(-scores, kind="mergesort")[:k]
            pairs = [(self.techniques[i]["id"], float(scores[i])) for i in order]
        # A score of zero means no shared words at all: that is "no match", not a weak match.
        return [{**self.by_id[i], "score": round(score, 4)} for i, score in pairs if i in self.by_id and score > 1e-6]
